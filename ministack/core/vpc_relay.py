# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""Gateway end of the private Docker exec channel, for VPC endpoints and Lambda runtimes."""
import asyncio
import logging
import os
import socket
import ssl
import struct
import threading
from ipaddress import IPv4Network
from pathlib import Path

from hypercorn.app_wrappers import ASGIWrapper
from hypercorn.asyncio.tcp_server import TCPServer
from hypercorn.asyncio.worker_context import WorkerContext
from hypercorn.config import Config

from ministack.core import tls, vpc_dns, vpc_endpoints
from ministack.core.responses import get_account_id, get_region, request_scope
from ministack.core.vpc_listener import CHUNK, RUNTIME_CONNECTIONS, Stream

logger = logging.getLogger("vpc_relay")


class _ExecRelay:
    network = None

    def _start(self, holder, *args):
        self.ready = threading.Event()
        self.closed = False
        script = Path(__file__).with_name("vpc_listener.py").read_text()
        _, stream = holder.exec_run(
            ["python", "-I", "-c", script, *args], user="65534:65534", stdin=True, socket=True)
        # docker-py returns SocketIO on Unix sockets, a socket on some transports.
        self.stream = stream
        self.sock = getattr(stream, "_sock", stream)
        self.thread = threading.Thread(target=self._serve, name="vpc-relay", daemon=True)
        try:
            self.sock.setblocking(False)
            self.thread.start()
        except Exception:
            self._close_stream()
            raise
        if not self.ready.wait(10) or self.closed:
            self.close()
            raise RuntimeError("VPC relay failed to start")

    def close(self):
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _close_stream(self):
        response = getattr(self.stream, "_response", None)
        if response is not None:
            response.close()
        else:
            self.stream.close()

    def _serve(self):
        recover = False
        try:
            with request_scope(*self.scope):
                asyncio.run(self._run())
        except Exception:
            if not self.closed:
                if self.network is None:
                    logger.exception("Lambda Runtime API channel stopped")
                else:
                    recover = self.ready.is_set()
                    logger.exception("VPC relay stopped for %s. DNS and endpoints unavailable.", self.network.router.id)
        finally:
            self.closed = True
            self.ready.set()
            self._close_stream()
        if recover:
            with request_scope(*self.scope):
                self.network.recover_relay(self)

    async def _run(self):
        reader, self.writer = await asyncio.open_connection(sock=self.sock)
        self.channels = {}
        self.jobs = set()
        buffer = bytearray()
        try:
            while True:
                # Docker's non-TTY multiplex header is independent of the
                # listener protocol. One frame may cross many Docker chunks.
                fd, length = struct.unpack("!B3xI", await reader.readexactly(8))
                if length > 2 * 1024 * 1024:
                    raise ValueError("Oversized Docker frame")
                chunk = await reader.readexactly(length)
                if fd != 1:
                    logger.error("VPC listener: %r", chunk[:512])
                    continue
                buffer.extend(chunk)
                while len(buffer) >= 9:
                    op, number, size = struct.unpack_from("!cII", buffer)
                    if size > CHUNK:
                        raise ValueError("Oversized listener frame")
                    if len(buffer) < 9 + size:
                        break
                    data = bytes(buffer[9:9 + size])
                    del buffer[:9 + size]
                    self._receive(op, number, data)
                await self.writer.drain()
        finally:
            self.writer.close()
            for stream in self.channels.values():
                stream.channel.close()
            for job in self.jobs:
                job.cancel()

    def _send(self, op, number, data=b""):
        self.writer.write(struct.pack("!cII", op, number, len(data)) + data)

    def _receive(self, op, number, data):
        if op == b"R":
            self.ready.set()
        elif op == b"C":
            if number in self.channels:
                raise ValueError("Duplicate listener connection")
            self._open(number, data)
        elif entry := self.channels.get(number):
            if op == b"X":
                entry.channel.close()
                entry.job.cancel()
            else:
                entry.receive(op, data)

    def _track(self, number, channel, server=None, *args):
        channel.setblocking(False)
        stream = self.channels[number] = Stream()
        stream.channel = channel
        stream.job = asyncio.create_task(self._connection(number, channel, stream, server, *args))
        self.jobs.add(stream.job)

        # Cancellation can arrive in the same Docker chunk as C, before
        # the coroutine has entered its try/finally.
        def done(task):
            self.jobs.discard(task)
            if self.channels.pop(number, None):
                channel.close()
                if server:
                    server.close()

        stream.job.add_done_callback(done)

    async def _forward(self, number, channel, stream):
        loop = asyncio.get_running_loop()
        try:
            while data := await stream.queue.get():
                await loop.sock_sendall(channel, data)
                self._send(b"W", number)
                await self.writer.drain()
            channel.shutdown(socket.SHUT_WR)
        except OSError:
            # TLS may already have closed the server end. Let reply
            # drain its buffered bytes before closing the socket.
            pass

    async def _reply(self, number, channel, stream):
        loop = asyncio.get_running_loop()
        while True:
            await stream.credit.acquire()
            data = await loop.sock_recv(channel, CHUNK)
            if not data:
                return
            self._send(b"D", number, data)
            await self.writer.drain()


class RuntimeRelay(_ExecRelay):
    """Every stream goes to the same gateway-local Runtime API."""

    def __init__(self, holder, port, on_close):
        self.scope = get_account_id(), get_region()
        self.port = port
        self.on_close = on_close
        self._start(holder)

    def _serve(self):
        try:
            super()._serve()
        finally:
            # The holder may disappear independently of pool eviction.
            self.on_close()

    def close(self):
        super().close()
        # No new connections once the API releases its ephemeral port.
        self.thread.join()

    def _open(self, number, data):
        if data or len(self.channels) >= RUNTIME_CONNECTIONS:
            self._send(b"X", number)
            return
        self._track(number, socket.socket())

    async def _connection(self, number, channel, stream, server):
        upload = None
        try:
            await asyncio.get_running_loop().sock_connect(channel, ("127.0.0.1", self.port))
            upload = asyncio.create_task(self._forward(number, channel, stream))
            await self._reply(number, channel, stream)
        except OSError:
            pass
        finally:
            if upload:
                upload.cancel()
            self._send(b"X", number)


class Relay(_ExecRelay):
    def __init__(self, network, resolver):
        self.network = network
        self.scope = get_account_id(), get_region()
        if not os.environ.get("MINISTACK_SSL_CERT") and self.scope[1] not in tls.certificate_regions():
            raise RuntimeError(f"VPC region {self.scope[1]} is not covered by TLS. Add it to MINISTACK_VPC_TLS_REGIONS.")
        self.ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            self.ssl.load_cert_chain(*tls.resolve_tls_material())
        except SystemExit as exc:
            raise RuntimeError("Cannot load endpoint TLS certificate") from exc
        self.ssl.set_alpn_protocols(["h2", "http/1.1"])
        self.ssl.set_servername_callback(lambda sock, name, ctx: setattr(sock, "endpoint_sni", name))
        self._start(network.router, resolver)

    def _receive(self, op, number, data):
        if op == b"U":
            task = next(iter(self.network.interfaces.values()), None)
            answer = vpc_dns.answer(task["VpcId"], data) if task and self.network.rules else None
            self._send(b"U", number, answer or b"")
        else:
            super()._receive(op, number, data)

    def _open(self, number, data):
        source, dest, port = struct.unpack("!4s4sH", data)
        src, dst = socket.inet_ntoa(source), socket.inet_ntoa(dest)
        binding = self.binding(src, dst, port)
        if binding is None or len(self.channels) >= 256:
            self._send(b"X", number)
            return
        # A private stream pair lets asyncio terminate TLS in the gateway.
        # No key, gateway address or listening socket goes in the namespace.
        channel, server = socket.socketpair()
        server.setblocking(False)
        self._track(number, channel, server, src, dst, port, binding)

    def binding(self, src, dst, port):
        if self.closed or not self.network.rules:
            return None
        task = self.network.tasks.get(src)
        if not task:
            return None
        eni = self.network.interfaces.get(task.get("_vpc_eni"))
        if not eni or eni["PrivateIpAddress"] != src:
            return None
        vpc = eni["VpcId"]
        if port == 53 and dst in ("169.254.169.253", str(IPv4Network(self.network.cidr)[2])):
            return eni, None
        kind = eni.get("InterfaceType", "interface")
        if port == 80 and ((dst == "169.254.170.2" and kind == "interface")
                           or (dst == "169.254.169.254" and kind == "agentic_ai")):
            return eni, None
        if port == 443:
            matches = [ep for ep, address, interface in vpc_endpoints.destinations(vpc)
                       if address == dst and (interface or vpc_endpoints.routed(ep, eni))]
            if len(matches) == 1:
                return eni, matches[0]
        return None

    async def _connection(self, number, channel, stream, server, src, dst, port, binding):
        from ministack.core.vpc_gateway import dispatch
        loop = asyncio.get_running_loop()

        def current():
            latest = self.binding(src, dst, port)
            return latest and latest[0] is binding[0] and latest[1] is binding[1]

        async def app(scope, receive, send):
            with request_scope(*self.scope):
                sni = getattr(writer.get_extra_info("ssl_object"), "endpoint_sni", None)
                await dispatch(scope, receive, send, current, self.network.tasks.get(src), *binding, sni)

        transport = None
        upload = asyncio.create_task(self._forward(number, channel, stream))
        pump = asyncio.create_task(self._reply(number, channel, stream))
        try:
            reader = asyncio.StreamReader()
            protocol = asyncio.StreamReaderProtocol(reader)
            transport, _ = await loop.connect_accepted_socket(
                lambda: protocol, server, ssl=self.ssl if port == 443 else None,
                ssl_handshake_timeout=8 if port == 443 else None)
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            if port == 53:
                while current():
                    size, = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 10))
                    if size > 4096:
                        break
                    packet = await asyncio.wait_for(reader.readexactly(size), 10)
                    if current() and (data := vpc_dns.answer(binding[0]["VpcId"], packet, tcp=True)):
                        writer.write(struct.pack("!H", len(data)) + data)
                        await writer.drain()
                writer.close()
            else:
                await TCPServer(ASGIWrapper(app), loop, Config(), WorkerContext(None), {}, reader, writer).run()
            await pump
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        except Exception:
            logger.exception("VPC connection failed")
        finally:
            upload.cancel()
            pump.cancel()
            self.channels.pop(number, None)
            channel.close()
            if transport:
                transport.abort()
            else:
                server.close()
            self._send(b"X", number)
