"""Exercise the Lambda holder channel with local sockets and a fake Docker exec."""
import asyncio
import http.client
import socket
import struct
from unittest.mock import Mock

import pytest

from ministack.core import vpc_listener
from ministack.core.lambda_runtime import ContainerRuntimeAPI
from ministack.services import lambda_svc as fn


@pytest.fixture(scope="session")
def reset_server():
    """No shared server."""


def frame(op, number=0, data=b""):
    return struct.pack("!cII", op, number, len(data)) + data


def docker(data, fd=1):
    return struct.pack("!B3xI", fd, len(data)) + data


def receive(peer):
    def read(size):
        data = bytearray()
        while len(data) < size:
            part = peer.recv(size - len(data))
            assert part
            data.extend(part)
        return bytes(data)
    op, number, size = struct.unpack("!cII", read(9))
    return op, number, read(size)


@pytest.fixture
def holder():
    sock, peer = socket.socketpair()
    with sock, peer:
        peer.settimeout(3)
        ready = frame(b"R")
        peer.sendall(docker(ready[:3]) + docker(b"stderr", 2) + docker(ready[3:]))
        holder = Mock()
        holder.exec_run.return_value = None, sock
        yield holder, peer


@pytest.fixture
def runtime(holder):
    box, peer = holder
    api = ContainerRuntimeAPI("127.0.0.1", holder=box, zone_id="use1-az1")
    try:
        yield api, peer
    finally:
        api.close()


def test_runtime_frames_and_credits(runtime, holder):
    api, peer = runtime
    args, kwargs = holder[0].exec_run.call_args
    assert args[0][:3] == ["python", "-I", "-c"] and len(args[0]) == 4
    assert kwargs == dict(user="65534:65534", stdin=True, socket=True)
    body = b"x" * (vpc_listener.CHUNK * (vpc_listener.WINDOW + 1))
    api.submit("id", body, deadline_ms=1, function_arn="arn")
    request = b"GET /2018-06-01/runtime/invocation/next HTTP/1.1\r\nHost: local\r\n\r\n"
    packet = frame(b"C", 1) + frame(b"D", 1, request)
    peer.sendall(docker(packet[:15]) + docker(packet[15:]))
    assert receive(peer) == (b"W", 1, b"")
    data = bytearray()
    for _ in range(vpc_listener.WINDOW):
        op, number, chunk = receive(peer)
        assert (op, number) == (b"D", 1) and len(chunk) <= vpc_listener.CHUNK
        data.extend(chunk)
    # A second connection still works while the poll has no credits.
    peer.sendall(docker(frame(b"C", 2) + frame(b"D", 2, b"GET / HTTP/1.0\r\n\r\n")))
    assert receive(peer) == (b"W", 2, b"")
    while True:
        op, number, chunk = receive(peer)
        assert number == 2
        if op == b"X":
            break
    while len(data.partition(b"\r\n\r\n")[2]) < len(body):
        peer.sendall(docker(frame(b"W", 1)))
        op, number, chunk = receive(peer)
        assert (op, number) == (b"D", 1)
        data.extend(chunk)
    assert data.partition(b"\r\n\r\n")[2] == body


def test_runtime_rejects_target_and_excess_connections(runtime):
    api, peer = runtime
    peer.sendall(docker(frame(b"C", 42, b"target")))
    assert receive(peer) == (b"X", 42, b"")
    limit = vpc_listener.RUNTIME_CONNECTIONS
    peer.sendall(docker(b"".join(frame(b"C", i) for i in range(limit + 1))))
    assert receive(peer) == (b"X", limit, b"")
    assert len(api.relay.channels) == limit


def test_runtime_listener_only_accepts_local_connections(monkeypatch):
    async def run():
        incoming = asyncio.StreamReader()
        ready = asyncio.Event()
        opened = []
        accept = None

        def send(packet):
            if packet == frame(b"R"):
                ready.set()
            else:
                opened.append(packet)

        async def listen(callback, host, port):
            nonlocal accept
            assert (host, port) == ("127.0.0.1", 9001)
            accept = callback

        monkeypatch.setattr(asyncio, "start_server", listen)
        task = asyncio.create_task(vpc_listener.listen(None, incoming, Mock(write=send)))
        await asyncio.wait_for(ready.wait(), 1)
        limit = vpc_listener.RUNTIME_CONNECTIONS
        writers = [Mock() for _ in range(limit + 1)]
        for writer in writers:
            writer.get_extra_info.return_value = ("127.0.0.1", 10000)
            asyncio.create_task(accept(asyncio.StreamReader(), writer))
        await asyncio.sleep(0)
        assert opened == [frame(b"C", n + 1) for n in range(limit)]
        writers[-1].close.assert_called_once()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    asyncio.run(run())


STREAMING = {"Transfer-Encoding": "chunked", "Lambda-Runtime-Function-Response-Mode": "streaming"}


@pytest.mark.parametrize("headers,body,sink", [
    ({"Content-Length": str(6 * 1024**2 + 1)}, b"", False),
    ({"Content-Length": "-1"}, b"", False),
    ({"Transfer-Encoding": "chunked"}, b"1\r\nx\r\n600000\r\n", False),
    # A streaming header doesn't raise the limit of a buffered invocation.
    (STREAMING, b"1\r\nx\r\n600000\r\n", False),
    (STREAMING, b"1\r\nx\r\nc800000\r\n", True),
])
def test_runtime_rejects_oversize_before_reading(runtime, headers, body, sink):
    api, _ = runtime
    api.submit("id", b"{}", deadline_ms=0, function_arn="", publish=(lambda chunk: None) if sink else None)
    api._take()
    conn = http.client.HTTPConnection(api.bind_host, api.port, timeout=2)
    try:
        conn.request("POST", "/2018-06-01/runtime/invocation/id/response", body, headers)
        assert conn.getresponse().status == 413
    finally:
        conn.close()


def test_runtime_accepts_a_large_stream(runtime):
    api, _ = runtime
    size = 0

    def publish(chunk):
        nonlocal size
        size += len(chunk)

    api.submit("id", b"{}", deadline_ms=0, function_arn="", publish=publish)
    api._take()
    conn = http.client.HTTPConnection(api.bind_host, api.port, timeout=10)
    try:
        conn.request("POST", "/2018-06-01/runtime/invocation/id/response", iter([b"x" * 1024**2] * 7),
                     STREAMING, encode_chunked=True)
        assert conn.getresponse().status == 202
    finally:
        conn.close()
    assert size == 7 * 1024**2


def test_runtime_channel_death_interrupts_invoke(runtime):
    api, peer = runtime
    box = Mock(status="running")
    box.reload.side_effect = peer.close
    with pytest.raises(RuntimeError, match="channel closed"):
        fn._invoke_runtime_api(box, api, {}, 2, "id", {})
    assert not api.reusable


@pytest.mark.parametrize("lost", [False, True])
def test_runtime_close_interrupts_poll_and_partial_body(runtime, lost):
    api, peer = runtime
    peer.sendall(docker(frame(b"C", 1) + frame(b"C", 2)
                        + frame(b"D", 1, b"GET /2018-06-01/runtime/invocation/next HTTP/1.0\r\n\r\n")
                        + frame(b"D", 2, b"POST / HTTP/1.0\r\nContent-Length: 10\r\n\r\nx")))
    assert {receive(peer), receive(peer)} == {(b"W", 1, b""), (b"W", 2, b"")}
    if lost:
        peer.close()
        api.relay.thread.join(3)
    else:
        api.close()
        assert peer.recv(1) == b""
    assert not api.relay.thread.is_alive() and not api._thread.is_alive()
    assert not api.relay.channels and not api._clients
    with pytest.raises(OSError):
        socket.create_connection((api.bind_host, api.port), timeout=1)


def test_native_image_immediate_exit_preserves_log(monkeypatch):
    client = Mock()
    client.images.get.return_value.attrs = {"Architecture": "amd64"}
    client.info.return_value = {"Architecture": "x86_64"}
    box = client.containers.create.return_value
    box.id, box.status, box.attrs = "native", "exited", {"State": {"ExitCode": 3}}
    box.logs.return_value = b"runtime crashed"
    monkeypatch.setattr(fn, "_get_docker_client", lambda: client)
    monkeypatch.setattr(fn, "_lambda_network", lambda _: "")
    monkeypatch.setattr(fn, "_runtime_api_address", lambda *_: ("127.0.0.1", "localhost"))
    monkeypatch.setattr(fn, "_host_docker_arch_cache", [])
    monkeypatch.setattr(fn, "_functions", {"native": {"architectures_declared": True}})
    monkeypatch.setattr(fn, "LAMBDA_DOCKER_FLAGS", "")
    config = dict(FunctionName="native", FunctionArn=fn._func_arn("native"), PackageType="Image",
                  ImageUri="test:latest", Architectures=["x86_64"])
    container, _ = fn._spawn_lambda_container(config, None)
    try:
        client.containers.create.assert_called_once()
        assert client.containers.create.call_args.kwargs["platform"] == "linux/amd64"
        result = fn._invoke_runtime_api(container, fn._image_runtime_apis[box.id], {}, 2, "id", config)
        assert result["body"]["errorType"] == "Runtime.ExitError"
        assert result["log"] == "runtime crashed"
    finally:
        fn._kill_pool_entry({"container": container})


@pytest.mark.parametrize("failure", ["create", "start", "init"])
def test_isolated_image_startup_cleanup(monkeypatch, holder, failure):
    from ministack.core.responses import get_account_id

    trusted, peer = holder
    client = Mock()
    client.images.get.return_value.attrs = {"Architecture": "amd64"}
    box = client.containers.create.return_value
    box.id, box.status = "isolated", "running"
    box.logs.side_effect = lambda **kw: (line for line in (b"init failed",))
    monkeypatch.setattr(fn, "_get_docker_client", lambda: client)
    monkeypatch.setattr(fn, "_host_docker_arch_cache", ["amd64"])
    monkeypatch.setattr(fn, "_warm_pool", {})
    monkeypatch.setattr(fn, "_image_runtime_apis", {})
    monkeypatch.setattr(fn, "_wire_cognito_issuer_host", Mock())
    monkeypatch.setattr(fn, "_ensure_reaper_thread", Mock())
    monkeypatch.setenv("MINISTACK_VPC_NETWORK", "1")

    def attach(workload, *args):
        workload.scope = get_account_id(), "us-east-1"
        workload.eni = {"SubnetId": "subnet"}
        workload.holder = trusted

    closed = Mock()

    def close(workload):
        workload.role.close()
        closed()

    monkeypatch.setattr(fn.vpc_network.Workload, "__init__", attach)
    monkeypatch.setattr(fn.vpc_network.Workload, "close", close)
    config = dict(FunctionName="isolated", FunctionArn=fn._func_arn("isolated"), PackageType="Image",
                  ImageUri="test:latest", Role=f"arn:aws:iam::{get_account_id()}:role/Test",
                  VpcConfig={"SubnetIds": ["subnet"]}, Timeout=1)

    if failure == "create":
        client.containers.create.side_effect = RuntimeError("create failed")
    elif failure == "start":
        box.start.side_effect = RuntimeError("start failed")
    else:
        def fail_init():
            body = b'{"errorType":"Init.Error"}'
            post = (b"POST /2018-06-01/runtime/init/error HTTP/1.0\r\nContent-Length: "
                    + str(len(body)).encode() + b"\r\n\r\n" + body)
            peer.sendall(docker(frame(b"C", 1) + frame(b"D", 1, post)))
            assert receive(peer) == (b"W", 1, b"")
            assert receive(peer)[2].startswith(b"HTTP/1.1 202")
        box.start.side_effect = fail_init

    result = fn._execute_function_docker({"config": config}, {}, "id")
    trusted.exec_run.assert_called_once()
    kwargs = client.containers.create.call_args.kwargs
    assert kwargs["environment"]["AWS_LAMBDA_RUNTIME_API"] == "127.0.0.1:9001"
    assert not {"ports", "network", "mounts", "extra_hosts"} & kwargs.keys()
    if failure == "init":
        assert result["body"]["errorType"] == "Init.Error" and result["log"] == "init failed"
        assert box.logs.call_args.kwargs["tail"] == 1024
    else:
        assert failure + " failed" in result["body"]["message"]
    assert not fn._image_runtime_apis
    closed.assert_called_once()
    assert trusted.exec_run.return_value[1].fileno() == -1
