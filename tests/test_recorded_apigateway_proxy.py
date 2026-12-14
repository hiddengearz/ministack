"""Replay the staging API Gateway HTTP_PROXY requests on the local gateway."""

import io
import json
import os
import re
import urllib.request
import uuid
import zipfile
from pathlib import Path

import pytest

_CAPTURE_DIR = Path(__file__).resolve().parents[1] / "captures/staging-2026-12-14"
_CAPTURE = json.loads((_CAPTURE_DIR / "pr24-apigateway-http-proxy.json").read_text())
_PORT = os.environ.get("GATEWAY_PORT", "4566")


@pytest.fixture
def recorded_echo_url(lam):
    name = "rec-proxy-echo-" + uuid.uuid4().hex[:8]
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as archive:
        archive.writestr("index.js", (_CAPTURE_DIR / "sources/echo-handler.js").read_bytes())
    lam.create_function(
        FunctionName=name, Runtime="nodejs22.x", Handler="index.handler",
        Role="arn:aws:iam::000000000000:role/rec-proxy", Code={"ZipFile": code.getvalue()},
    )
    try:
        yield lam.create_function_url_config(FunctionName=name, AuthType="NONE")["FunctionUrl"]
    finally:
        lam.delete_function(FunctionName=name)


def _replay(api_id, capture):
    request = capture["request"]
    url = re.sub(r"^<[^>]+>", f"http://{api_id}.execute-api.localhost:{_PORT}", request["url"])
    if request["url"].startswith("<rest-invoke-url>"):
        url = url.replace(f":{_PORT}/", f":{_PORT}/v1/", 1)
    req = urllib.request.Request(url, headers=request["headers"])
    with urllib.request.urlopen(req, timeout=10) as response:
        return response.status, response.headers, json.loads(response.read())


@pytest.mark.parametrize("fixed_query", ["", "?fixed=1"], ids=["uri-path", "uri-query"])
def test_recorded_http_api_proxy_uses_integration_uri(apigw, recorded_echo_url, fixed_query):
    entry = _CAPTURE[5]
    api_id = apigw.create_api(Name="recorded-v2-proxy", ProtocolType="HTTP")["ApiId"]
    try:
        integration_id = apigw.create_integration(
            ApiId=api_id, IntegrationType="HTTP_PROXY", IntegrationMethod="GET",
            IntegrationUri=recorded_echo_url + fixed_query,
        )["IntegrationId"]
        apigw.create_route(ApiId=api_id, RouteKey="GET /fn", Target=f"integrations/{integration_id}")
        apigw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
        status, headers, payload = _replay(api_id, entry)
        assert status == entry["http"]["status"]
        expected = json.loads(entry["response"]["body"])["event"]
        event = payload["event"]
        assert event["rawPath"] == expected["rawPath"]
        assert event["rawQueryString"] == ("fixed=1&" if fixed_query else "") + expected["rawQueryString"]
        assert event["headers"]["x-custom"] == expected["headers"]["x-custom"]
        assert headers["x-probe"] == entry["http"]["headers"]["x-probe"]
    finally:
        apigw.delete_api(ApiId=api_id)


@pytest.fixture
def recorded_rest_proxy(apigw_v1, recorded_echo_url):
    api_id = apigw_v1.create_rest_api(name="recorded-rest-proxy")["id"]
    try:
        root = next(item for item in apigw_v1.get_resources(restApiId=api_id)["items"] if item["path"] == "/")
        resource = apigw_v1.create_resource(restApiId=api_id, parentId=root["id"], pathPart="echo")["id"]
        apigw_v1.put_method(restApiId=api_id, resourceId=resource, httpMethod="GET", authorizationType="NONE")
        apigw_v1.put_integration(
            restApiId=api_id, resourceId=resource, httpMethod="GET",
            type="HTTP_PROXY", integrationHttpMethod="GET", uri=recorded_echo_url,
        )
        apigw_v1.create_deployment(restApiId=api_id, stageName="v1")
        yield api_id
    finally:
        apigw_v1.delete_rest_api(restApiId=api_id)


def test_recorded_rest_proxy_forwarded_headers(recorded_rest_proxy):
    entry = _CAPTURE[8]
    status, _, payload = _replay(recorded_rest_proxy, entry)
    expected = json.loads(entry["response"]["body"])["event"]["headers"]
    headers = payload["event"]["headers"]
    assert status == entry["http"]["status"]
    assert headers["x-amzn-apigateway-api-id"] == recorded_rest_proxy
    for name in ("x-amzn-tls-version", "x-amzn-tls-cipher-suite", "x-forwarded-port", "x-forwarded-proto", "x-custom"):
        assert headers[name] == expected[name]
    assert headers["x-forwarded-for"] == "127.0.0.1"
    assert re.fullmatch(r"Self=1-[0-9a-f]{8}-[0-9a-f]{24};Root=1-[0-9a-f]{8}-[0-9a-f]{24}", headers["x-amzn-trace-id"])
    assert "connection" not in headers


def test_recorded_rest_proxy_response_headers(recorded_rest_proxy):
    entry = _CAPTURE[8]
    status, headers, _ = _replay(recorded_rest_proxy, entry)
    assert status == entry["http"]["status"]
    for name in entry["http"]["headers"]:
        if name.lower().startswith(("x-amzn-remapped-", "x-amz-apigw-id")):
            assert headers.get(name), name
    assert headers["x-probe"] == entry["http"]["headers"]["x-probe"]
    assert headers["x-amzn-Remapped-Content-Length"] == headers["Content-Length"]
    assert "x-amz-request-id" not in headers
