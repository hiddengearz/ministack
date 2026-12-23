"""Run both halves of the exec protocol over local sockets, without Docker."""
import asyncio
import hashlib
import os
import socket
import ssl
import struct
import tracemalloc
import uuid
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ministack.core import tls, vpc_listener, vpc_relay
from ministack.core.responses import get_account_id, request_scope
from ministack.core.vpc_network import Network
from ministack.services import ec2, s3


@pytest.fixture(scope="session")
def reset_server():
    pass


@pytest.fixture
def network(tmp_path, monkeypatch):
    monkeypatch.setenv("MINISTACK_VPC_NETWORK", "1")
    monkeypatch.setattr(tls, "private_tls_dir", lambda: str(tmp_path))
    with request_scope(str(uuid.uuid4().int)[:12], "us-east-1"):
        ec2._ensure_defaults_initialized()
        network = Network(Mock(id="router"), "172.31.0.0/16")
        network.rules = "installed"
        network.interfaces["eni"] = dict(VpcId=ec2._DEFAULT_VPC_ID, PrivateIpAddress="172.31.0.5")
        network.tasks["172.31.0.5"] = {"_vpc_eni": "eni"}
        yield network


async def start(network, monkeypatch):
    loop = asyncio.get_running_loop()
    host = "s3.us-east-1.amazonaws.com"
    cert, key = tls.resolve_tls_material()
    relay = object.__new__(vpc_relay.Relay)
    relay.network, relay.closed, relay.channels, relay.jobs = network, False, {}, set()
    relay.scope = get_account_id(), "us-east-1"
    relay.ready = asyncio.Event()
    relay.ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    relay.ssl.load_cert_chain(cert, key)
    ep = {"ServiceName": "com.amazonaws.us-east-1.s3", "VpcId": ec2._DEFAULT_VPC_ID, "VpcEndpointId": "vpce-a"}
    relay.binding = lambda *args: (network.interfaces["eni"], ep)
    incoming = asyncio.StreamReader()

    async def drain():
        await asyncio.sleep(0)

    relay.sent = {}

    def deliver(frame):
        op, number, size = struct.unpack_from("!cII", frame)
        if op == b"D":
            relay.sent[number] = relay.sent.get(number, 0) + size
        incoming.feed_data(frame)

    relay.writer = SimpleNamespace(write=deliver, drain=drain)
    seen = []

    def write(frame):
        op, number, size = struct.unpack_from("!cII", frame)
        seen.append(op)
        if not network.rules:
            return
        relay._receive(op, number, frame[9:])

    async def listen(callback, address, port):
        relay.accept = callback

    async def udp(factory, **kwargs):
        relay.dns = factory()
        relay.dns.connection_made(Mock())

    monkeypatch.setattr(asyncio, "start_server", listen)
    monkeypatch.setattr(loop, "create_datagram_endpoint", udp)
    output = SimpleNamespace(write=write, drain=drain, transport=SimpleNamespace(get_write_buffer_size=lambda: 0))
    relay.listener = asyncio.create_task(vpc_listener.listen("172.31.0.2", incoming, output))
    await asyncio.wait_for(relay.ready.wait(), 2)

    async def connect(source="172.31.0.5", secure=True):
        left, right = socket.socketpair()
        reader, writer = await asyncio.open_connection(sock=left)
        writer.get_extra_info = {"peername": (source, 1234), "sockname": ("172.31.0.6", 443)}.get
        asyncio.create_task(relay.accept(reader, writer))
        if not secure:
            return await asyncio.open_connection(sock=right)
        return await asyncio.open_connection(sock=right, ssl=ssl.create_default_context(cafile=cert),
                                             server_hostname=host)
    return relay, connect, seen


def test_limits_and_idle(network, monkeypatch):
    async def run():
        relay, connect, seen = await start(network, monkeypatch)
        clients = [await connect(secure=False) for _ in range(70)]
        await asyncio.sleep(.05)
        assert 0 < len(relay.channels) <= 64
        extra, other = await connect(source="172.31.0.8", secure=False)
        clients.append((extra, other))
        await asyncio.sleep(.05)
        assert len(relay.channels) == 65
        await asyncio.wait_for(asyncio.gather(*(r.read() for r, w in clients)), 12)
        for _, writer in clients:
            writer.close()
        assert not relay.channels
    asyncio.run(run())


def test_dns_quota(network, monkeypatch):
    async def run():
        relay, connect, seen = await start(network, monkeypatch)
        network.rules = None  # hold replies
        for _ in range(512):
            relay.dns.datagram_received(bytes(12), ("172.31.0.5", 1234))
        assert 0 < seen.count(b"U") <= 128
        before = len(seen)
        relay.dns.datagram_received(bytes(12), ("172.31.0.7", 1234))
        assert len(seen) == before + 1
    asyncio.run(run())


@pytest.mark.parametrize("recover", [True, False])
def test_relay_loss(network, caplog, recover):
    import time
    sock, peer = socket.socketpair()
    peer.sendall(struct.pack("!B3xIcII", 1, 9, b"R", 0, 0))
    new, other = socket.socketpair()
    other.sendall(struct.pack("!B3xIcII", 1, 9, b"R", 0, 0))
    network.router.exec_run.side_effect = [(None, sock), (None, new) if recover else OSError("exec failed")]
    task = network.tasks["172.31.0.5"]
    relay = network.relay = vpc_relay.Relay(network, "172.31.0.2")
    args = ("172.31.0.5", "172.31.0.2", 53)
    assert relay.binding(*args)
    peer.close()
    for _ in range(100):
        if network.relay is not relay or "restart tasks" in caplog.text:
            break
        time.sleep(.01)
    assert not relay.binding(*args)
    try:
        assert "router" in caplog.text
        if recover:
            assert network.relay is not relay and network.relay.binding(*args)
            assert network.tasks["172.31.0.5"] is task
            packet = struct.pack("!6H", 1, 256, 1, 0, 0, 0) + b"\x02xx\0\0\1\0\1"
            other.settimeout(2)
            other.sendall(struct.pack("!B3xIcII", 1, 9 + len(packet), b"U", 7, len(packet)) + packet)
            assert other.recv(9) == struct.pack("!cII", b"U", 7, len(packet))
            assert other.recv(512)[3] & 15 == 3
        else:
            assert "restart tasks" in caplog.text and "exec failed" in caplog.text
    finally:
        network.relay.close()
        other.close()
        new.close()


def test_large_s3_transfers(network, monkeypatch):
    bucket = "transfer-" + get_account_id()
    block = os.urandom(65536)
    count = 3200
    size = len(block) * count
    expected = hashlib.sha256()
    for _ in range(count):
        expected.update(block)
    packet = struct.pack("!6H", 1, 256, 1, 0, 0, 0) + b"\x02xx\0\0\1\0\1"

    async def run():
        await s3.handle_request("PUT", "/" + bucket, {}, b"", {}, internal=True)
        relay, connect, _ = await start(network, monkeypatch)

        async def begin(method):
            reader, writer = await connect()
            path = "/" + bucket if method == "HEAD" else "/" + bucket + "/file"
            writer.write((f"{method} {path} HTTP/1.1\r\nHost: s3.us-east-1.amazonaws.com\r\n"
                          f"Authorization: AWS4-HMAC-SHA256 Credential={get_account_id()}/20260101/us-east-1/s3/aws4_request\r\n"
                          f"Content-Length: {size if method == 'PUT' else 0}\r\n\r\n").encode())
            return reader, writer

        async def probe():
            relay.dns.transport.sendto.reset_mock()
            relay.dns.datagram_received(packet, ("172.31.0.8", 5000))
            reader, writer = await begin("HEAD")
            assert b" 200 " in await reader.readuntil(b"\r\n\r\n")
            relay.dns.transport.sendto.assert_called()
            writer.close()

        reader, writer = await begin("PUT")
        for i in range(count):
            writer.write(block)
            await writer.drain()
            if i == 100:
                await asyncio.wait_for(probe(), 2)
        assert b" 200 " in await reader.readuntil(b"\r\n\r\n")
        writer.close()
        assert hashlib.sha256(s3._get_object_data(bucket, "file")).digest() == expected.digest()
        # Include Hypercorn and TLS buffers, not just frames on the pipe.
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            before = tracemalloc.get_traced_memory()[0]
            stalled, stuck = await begin("GET")
            stalled_number = max(relay.channels)
            await asyncio.sleep(.25)
            assert tracemalloc.get_traced_memory()[0] - before < 12 * 1024 * 1024
        finally:
            if not tracing:
                tracemalloc.stop()
        reader, writer = await begin("GET")
        assert b" 200 " in await reader.readuntil(b"\r\n\r\n")
        await asyncio.sleep(.25)
        received = hashlib.sha256()
        for i in range(count):
            if i % 16 == 0:
                await asyncio.sleep(.002)
            if i == 100:
                await asyncio.wait_for(probe(), 2)
            received.update(await reader.readexactly(len(block)))
        assert received.digest() == expected.digest()
        assert 0 < relay.sent[stalled_number] < 2 * 1024 * 1024
        assert stalled_number in relay.channels and not stalled.at_eof()
        writer.close()
        stuck.transport.abort()
        await asyncio.wait_for(asyncio.gather(*list(relay.jobs), return_exceptions=True), 10)
        assert not relay.channels
        await s3.handle_request("DELETE", "/" + bucket + "/file", {}, b"", {}, internal=True)
    asyncio.run(asyncio.wait_for(run(), 60))
