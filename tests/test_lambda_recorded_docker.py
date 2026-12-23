"""Replay the recorded Lambda probes on real Docker, independent of the gateway's executor."""

import asyncio
import json
import uuid
from contextlib import closing
from pathlib import Path

import pytest

from ministack.core.responses import request_scope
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


def test_recorded_docker_image_env(docker_function):
    entry = json.loads((_CAPTURE / "pr19-lambda-image-runtime-api.json").read_text())[6]
    names = next(json.loads(line[4:])["v"] for line in entry["response"]["messages"]
                 if line.startswith('OBS {"k":"env_names"'))
    # Use the probe's base image and entrypoint, returning the names directly instead of via logs.
    probe = """
    const env = process.env;
    const base = 'http://' + env.AWS_LAMBDA_RUNTIME_API + '/2018-06-01/runtime/invocation/';
    const next = await fetch(base + 'next');
    const result = {names: Object.keys(env), context: env.AWS_XRAY_CONTEXT_MISSING};
    if (env.AWS_LAMBDA_METADATA_API) {
      const url = 'http://' + env.AWS_LAMBDA_METADATA_API + '/2026-01-15/metadata/execution-environment';
      result.denied = (await fetch(url)).status;
      const headers = {Authorization: 'Bearer ' + env.AWS_LAMBDA_METADATA_TOKEN};
      result.invalid = (await fetch(url, {headers: {Authorization: 'Bearer wrong'}})).status;
      result.method = (await fetch(url, {headers, method: 'POST'})).status;
      const response = await fetch(url, {headers});
      result.cache = response.headers.get('cache-control');
      result.metadata = await response.json();
    }
    await fetch(base + next.headers.get('lambda-runtime-aws-request-id') + '/response',
                {method: 'POST', body: JSON.stringify(result)});
    """
    name = docker_function(Code={"ImageUri": "public.ecr.aws/lambda/nodejs:22"},
                           ImageConfig={"EntryPoint": ["/var/lang/bin/node"],
                                        "Command": ["--input-type=module", "-e", probe]})
    status, _, payload = asyncio.run(svc._invoke(name, {}, {}))
    assert status == 200, payload
    result = json.loads(payload)
    unsupported = {"AWS_EXECUTION_ENV", "AWS_LAMBDA_TLS_PROFILE", "AWS_XRAY_DAEMON_ADDRESS",
                   "_AWS_XRAY_DAEMON_ADDRESS", "_AWS_XRAY_DAEMON_PORT"}
    docker_and_sdk = {"HOSTNAME", "HOME", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3",
                      "AWS_DISABLE_HOST_PREFIX_INJECTION"}
    assert set(result["names"]) - docker_and_sdk == set(names) - unsupported
    assert result["context"] == "LOG_ERROR"
    assert result["denied"] == result["invalid"] == 401
    assert result["method"] == 405
    assert result["metadata"] == {"AvailabilityZoneID": "use1-az1"}
    assert result["cache"] == "private, max-age=43200, immutable"
