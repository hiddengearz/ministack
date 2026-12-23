# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""Gateway end of the private Docker exec channel, one per VPC namespace."""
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
from ministack.core.vpc_listener import CHUNK, Stream

logger = logging.getLogger("vpc_relay")


class Relay:
    def __init__(self, network, resolver):
        self.network = network
        self.scope = get_account_id(), get_region()
        if not os.environ.get("MINISTACK_SSL_CERT") and self.scope[1] not in tls.certificate_regions():
            raise RuntimeError(f"VPC region {self.scope[1]} is not covered by TLS. Add it to MINISTACK_VPC_TLS_REGIONS.")
        self.ready = threading.Event()
        self.closed = False
        self.ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            self.ssl.load_cert_chain(*tls.resolve_tls_material())
        except SystemExit as exc:
            raise RuntimeError("Cannot load endpoint TLS certificate") from exc
        self.ssl.set_alpn_protocols(["h2", "http/1.1"])
        self.ssl.set_servername_callback(lambda sock, name, ctx: setattr(sock, "endpoint_sni", name))
        script = Path(__file__).with_name("vpc_listener.py").read_text()
        _, stream = network.router.exec_run(
            ["python", "-I", "-c", script, resolver], user="65534:65534", stdin=True, socket=True)
        # docker-py returns SocketIO on Unix sockets, a socket on some transports.
        self.stream = stream
        self.sock = getattr(stream, "_sock", stream)
        self.sock.setblocking(False)
        threading.Thread(target=self._serve, name="vpc-relay", daemon=True).start()
        if not self.ready.wait(10) or self.closed:
            self.close()
            raise RuntimeError("VPC relay failed to start")

    def close(self):
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _serve(self):
        recover = False
        try:
            with request_scope(*self.scope):
                asyncio.run(self._run())
        except Exception:
            if not self.closed:
                recover = self.ready.is_set()
                logger.exception("VPC relay stopped for %s. DNS and endpoints unavailable.", self.network.router.id)
        finally:
            self.closed = True
            self.ready.set()
            response = getattr(self.stream, "_response", None)
            if response is not None:
                response.close()
            else:
                self.stream.close()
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
                chunk = await reader.readexactly(length)
                if fd != 1:
                    logger.error("VPC listener: %r", chunk[:512])
                    continue
                buffer.extend(chunk)
                while len(buffer) >= 9:
                    op, number, size = struct.unpack_from("!cII", buffer)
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
        elif op == b"U":
            task = next(iter(self.network.interfaces.values()), None)
            answer = vpc_dns.answer(task["VpcId"], data) if task and self.network.rules else None
            self._send(b"U", number, answer or b"")
        elif op == b"C":
            source, dest, port = struct.unpack("!4s4sH", data)
            src, dst = socket.inet_ntoa(source), socket.inet_ntoa(dest)
            binding = self.binding(src, dst, port)
            if binding is None or len(self.channels) >= 256:
                self._send(b"X", number)
                return
            # A private stream pair lets asyncio terminate TLS in the gateway.
            # No key, gateway address or listening socket goes in the namespace.
            channel, server = socket.socketpair()
            channel.setblocking(False)
            server.setblocking(False)
            stream = Stream()
            job = asyncio.create_task(self._connection(number, server, channel, stream, src, dst, port, binding))
            stream.job = job
            stream.channel = channel
            self.channels[number] = stream
            self.jobs.add(job)
            # Cancellation can arrive in the same Docker chunk as C,
            # before _connection has entered its try/finally.
            def done(task):
                self.jobs.discard(task)
                if self.channels.pop(number, None):
                    channel.close()
                    server.close()

            job.add_done_callback(done)
        elif entry := self.channels.get(number):
            if op == b"X":
                entry.channel.close()
                entry.job.cancel()
            else:
                entry.receive(op, data)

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

    async def _connection(self, number, server, channel, stream, src, dst, port, binding):
        from ministack.core.vpc_gateway import dispatch
        loop = asyncio.get_running_loop()

        async def forward():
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

        async def reply():
            while True:
                await stream.credit.acquire()
                data = await loop.sock_recv(channel, CHUNK)
                if not data:
                    return
                self._send(b"D", number, data)
                await self.writer.drain()

        def current():
            latest = self.binding(src, dst, port)
            return latest and latest[0] is binding[0] and latest[1] is binding[1]

        async def app(scope, receive, send):
            with request_scope(*self.scope):
                sni = getattr(writer.get_extra_info("ssl_object"), "endpoint_sni", None)
                await dispatch(scope, receive, send, current, self.network.tasks.get(src), *binding, sni)

        transport = None
        upload = asyncio.create_task(forward())
        pump = asyncio.create_task(reply())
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
