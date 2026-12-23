"""Replay the image Runtime API calls observed by the recorded probe."""

import http.client
import json
import uuid
from pathlib import Path

import pytest

from ministack.core.lambda_runtime import ContainerRuntimeAPI

_CAPTURE = Path(__file__).resolve().parent / "fixtures/aws-recordings/pr19-lambda-image-runtime-api.json"
_TRACE = "Root=1-12345678-1234567890abcdef12345678;Sampled=0"
_BASE = "/2018-06-01/runtime"


def _observations():
    entries = json.loads(_CAPTURE.read_text())
    observations = {}
    for line in entries[-1]["response"]["messages"]:
        if line.startswith("OBS "):
            observation = json.loads(line[4:])
            observations.setdefault(observation["k"], observation["v"])
    return observations


@pytest.fixture
def runtime_call():
    api = ContainerRuntimeAPI("127.0.0.1")
    api.allow({"127.0.0.1"})
    conn = http.client.HTTPConnection("127.0.0.1", api.port, timeout=5)
    entry = _observations()["next"]
    request_id = str(uuid.uuid4())
    api.submit(request_id, entry["body"].encode(), deadline_ms=int(entry["headers"]["lambda-runtime-deadline-ms"]),
               function_arn=entry["headers"]["lambda-runtime-invoked-function-arn"], trace_id=_TRACE)

    def call(method, path, body=None):
        conn.request(method, _BASE + path.replace("{id}", request_id), body=body)
        response = conn.getresponse()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()

    try:
        yield request_id, call
    finally:
        conn.close()
        api.close()


def _assert_reply(response, observation):
    status, headers, body = response
    expected = _observations()[observation]
    assert status == expected["status"]
    assert body == expected["body"].encode()
    assert {k: v for k, v in headers.items() if k != "date"} == {
        k: v for k, v in expected["headers"].items() if k != "date"
    }


def test_recorded_runtime_next_headers(runtime_call):
    request_id, call = runtime_call
    status, headers, body = call("GET", "/invocation/next")
    entry = _observations()["next"]
    expected_headers = entry["headers"].copy()
    expected_headers.pop("date")
    expected_headers["lambda-runtime-aws-request-id"] = request_id
    expected_headers["lambda-runtime-invocation-id"] = str(uuid.UUID(headers["lambda-runtime-invocation-id"]))
    expected_headers["lambda-runtime-trace-id"] = _TRACE
    assert status == entry["status"]
    assert body == entry["body"].encode()
    assert {k: v for k, v in headers.items() if k != "date"} == expected_headers


@pytest.mark.parametrize(("method", "path", "body", "observation"), [
    ("GET", "/invocation/nextx", None, "next_wrong_path"),
    ("GET", "/invocation/{id}/response", None, "response_get"),
    ("POST", "/invocation/00000000-0000-0000-0000-000000000000/response", b'{"a":1}', "bogus_response"),
    ("POST", "/invocation/00000000-0000-0000-0000-000000000000/error", b'{"errorMessage":"x"}', "bogus_error"),
    ("POST", "/init/error", b'{"errorMessage":"x","errorType":"T"}', "init_error_after_init"),
    ("POST", "/invocation/{id}/response", b'{"ok":true}', "response_post"),
    ("POST", "/invocation/{id}/error", b'{"errorMessage":"probe failure"}', "error_post"),
])
def test_recorded_runtime_replies(runtime_call, method, path, body, observation):
    _, call = runtime_call
    call("GET", "/invocation/next")
    _assert_reply(call(method, path, body), observation)


@pytest.mark.parametrize(("first", "second", "observation"), [
    ("response", "response", "response_post_again"),
    ("response", "error", "error_post_after_response"),
    ("error", "error", "error_post_after_response"),
])
def test_recorded_runtime_duplicate_result(runtime_call, first, second, observation):
    _, call = runtime_call
    call("GET", "/invocation/next")
    assert call("POST", "/invocation/{id}/" + first, b"{}")[0] == 202
    _assert_reply(call("POST", "/invocation/{id}/" + second, b"{}"), observation)


def test_image_metadata_requires_bearer_token_and_reports_environment_zone():
    api = ContainerRuntimeAPI("127.0.0.1", zone_id="use1-az2")
    api.allow({"127.0.0.1"})
    conn = http.client.HTTPConnection("127.0.0.1", api.port, timeout=5)
    path = "/2026-01-15/metadata/execution-environment"
    try:
        for headers in ({}, {"Authorization": "Bearer wrong"}):
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            assert response.status == 401
            response.read()
        headers = {"Authorization": f"Bearer {api.metadata_token}"}
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        assert response.status == 200
        assert response.getheader("Cache-Control") == "private, max-age=43200, immutable"
        assert json.loads(response.read()) == {"AvailabilityZoneID": "use1-az2"}
        conn.request("POST", path, headers=headers)
        response = conn.getresponse()
        assert response.status == 405
        assert response.getheader("Allow") == "GET"
    finally:
        conn.close()
        api.close()
