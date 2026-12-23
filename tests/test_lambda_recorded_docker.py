"""Replay the recorded Lambda probes on real Docker, independent of the gateway's executor."""

import asyncio
import base64
import io
import json
import re
import time
import uuid
import zipfile
from contextlib import closing
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from botocore.eventstream import EventStreamBuffer

from ministack.core.responses import StreamingResponse, request_scope
from ministack.services import lambda_svc as svc

pytestmark = pytest.mark.data_plane
_CAPTURE = Path(__file__).resolve().parent / "fixtures/aws-recordings"


@pytest.fixture
def docker_function(monkeypatch, tmp_path):
    docker = pytest.importorskip("docker")
    try:
        with closing(docker.from_env()) as client:
            client.ping()
    except docker.errors.DockerException as exc:
        pytest.skip(f"Docker unavailable: {exc}")
    # A separate mount per test avoids Docker reusing a deleted bind path.
    monkeypatch.setattr(svc, "_DOCKER_EXTRACT_CACHE", str(tmp_path))
    monkeypatch.setattr(svc, "_docker_extract_dirs", {})
    monkeypatch.setattr(svc, "LAMBDA_EXECUTOR", "docker")
    monkeypatch.setattr(svc, "LAMBDA_STRICT", True)
    name = f"docker-replay-{uuid.uuid4().hex[:8]}"

    def create(**kwargs):
        status, _, body = svc._create_function(dict(FunctionName=name, Timeout=30, **kwargs))
        assert status == 201, body
        return name

    with request_scope("000000000000", "us-east-1"):
        try:
            yield create
        finally:
            svc._delete_function_url_config(name, None)
            svc._delete_function(name, {})


def _normalize(data):
    return re.sub(rb" t=\d+\n", b" t=<elapsed>\n", data)


@pytest.mark.parametrize("index,runtime", [
    (5, "nodejs22.x"), (6, "nodejs22.x"), (7, "nodejs22.x"), (11, "nodejs22.x"),
    (12, "nodejs22.x"), (12, "nodejs24.x"),
])
def test_recorded_docker_stream(docker_function, index, runtime, monkeypatch):
    # Failure metadata must survive a delayed or missing Docker log.
    if index == 12:
        from docker.models.containers import Container
        monkeypatch.setattr(Container, "logs", lambda *args, **kwargs: b"")
    entry = json.loads((_CAPTURE / "pr23-lambda-response-streaming.json").read_text())[index]
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as archive:
        archive.write(_CAPTURE / "sources/stream-handler.js", "index.js")
    name = docker_function(Runtime=runtime, Handler="index.handler",
                           Code={"ZipFile": base64.b64encode(code.getvalue())})
    url = entry["request"].get("url")
    recorded = entry["response"]["chunks" if url else "events"]
    frames = []

    async def send(message):
        if message["body"]:
            frames.append((time.monotonic(), message["body"]))

    async def replay():
        if url:
            _, _, data = svc._create_function_url_config(name, {"InvokeMode": "RESPONSE_STREAM"}, None)
            url_id = urlsplit(json.loads(data)["FunctionUrl"]).hostname.split(".")[0]
            response = await svc.handle_function_url_request(
                url_id, "GET", "/", {}, b"", parse_qs(urlsplit(url).query))
        else:
            response = await svc._invoke_with_response_stream(name, json.loads(entry["request"]["Payload"]), {})
        status, headers, body = response
        assert status == entry["http"]["status"], body
        assert isinstance(body, StreamingResponse), body
        await body.runner(send, None)
        if url:
            assert headers["Content-Type"] == entry["http"]["headers"]["Content-Type"]

    asyncio.run(replay())
    assert len(frames) == len(recorded)
    for (before, _), (after, _), left, right in zip(frames, frames[1:], recorded, recorded[1:]):
        interval = right["t"] - left["t"]
        assert interval / 2 < after - before < interval + 1.5
    for (_, data), item in zip(frames, recorded):
        if url:
            assert _normalize(data) == _normalize(item["bytes"].encode())
            continue
        buffer = EventStreamBuffer()
        buffer.add_data(data)
        event, = buffer
        assert event.headers[":event-type"] == item["event"]
        if item["event"] == "PayloadChunk":
            assert _normalize(event.payload) == _normalize(item["value"]["Payload"].encode())
        else:
            complete = json.loads(event.payload)
            expected = item["value"]
            assert complete.keys() == expected.keys()
            if expected:
                assert complete["ErrorCode"] == expected["ErrorCode"]
                details = json.loads(complete["ErrorDetails"])
                assert complete["ErrorDetails"] == json.dumps(details, separators=(",", ":"))
                recorded_error = json.loads(expected["ErrorDetails"])
                trace = details.pop("trace")
                recorded_trace = recorded_error.pop("trace")
                assert details == recorded_error
                # V8 names the AWS handler but leaves the shim's callback anonymous.
                # The checked-in handler throws one line earlier than the capture.
                assert trace[0] == recorded_trace[0]
                assert "/var/task/index.js:" in trace[1] and "/var/task/index.js:" in recorded_trace[1]
                assert any("/var/runtime/" in frame for frame in trace[2:])
