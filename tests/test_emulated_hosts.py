"""AWS hostnames of emulated resources, as the containers MiniStack starts see them.

In-process: the stores are read directly and containers are fakes, so nothing
here opens a socket or needs Docker. The Docker-backed proof is in test_lambda.py.
"""

import json
import types

import pytest

from ministack.core import emulated_hosts
from ministack.core.responses import request_scope
from ministack.services import apigateway, apigateway_v1, lambda_svc
from ministack.services.cloudformation import provisioners


class _FakeContainer:
    """Answers `cat /etc/hosts` and the `sh -c printf` rewrite the way a container would."""

    def __init__(self, hosts):
        self.id = f"fake-{id(self)}"
        self.hosts = hosts
        self.calls = []

    def exec_run(self, cmd, environment=None, user=None):
        self.calls.append(cmd)
        if cmd == ["cat", "/etc/hosts"]:
            return types.SimpleNamespace(exit_code=0, output=self.hosts.encode())
        self.hosts = environment["H"] + "\n"
        return types.SimpleNamespace(exit_code=0, output=b"")


@pytest.fixture
def tracked(monkeypatch):
    monkeypatch.setattr(emulated_hosts, "_containers", {})
    yield emulated_hosts._containers


def _rest_api(region):
    with request_scope("000000000000", region):
        status, _h, body = apigateway_v1._create_rest_api({"name": "emulated-hosts"})
    assert status == 201
    return json.loads(body)["id"]


def _http_api(region):
    with request_scope("000000000000", region):
        status, _h, body = apigateway._create_api({"name": "emulated-hosts", "protocolType": "HTTP"})
    assert status == 201
    return json.loads(body)["apiId"]


def _drop(region, rest_ids=(), http_ids=()):
    with request_scope("000000000000", region):
        for api_id in rest_ids:
            apigateway_v1._delete_rest_api(api_id)
        for api_id in http_ids:
            apigateway._delete_api(api_id)


def test_hostnames_names_every_api_and_function_url_by_its_aws_name(tracked):
    rest_id, http_id = _rest_api("eu-west-1"), _http_api("ap-southeast-2")
    url = "https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-west-2.on.aws/"
    with request_scope("111111111111", "us-west-2"):
        lambda_svc._function_urls["emulated-hosts-fn"] = {"FunctionUrl": url}
    try:
        names = emulated_hosts.hostnames()
        assert f"{rest_id}.execute-api.eu-west-1.amazonaws.com" in names
        assert f"{http_id}.execute-api.ap-southeast-2.amazonaws.com" in names
        assert "abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-west-2.on.aws" in names
    finally:
        _drop("eu-west-1", rest_ids=[rest_id])
        _drop("ap-southeast-2", http_ids=[http_id])
        with request_scope("111111111111", "us-west-2"):
            del lambda_svc._function_urls["emulated-hosts-fn"]


def test_add_to_maps_names_to_the_gateway_and_keeps_explicit_entries(tracked):
    rest_id = _rest_api("us-east-1")
    name = f"{rest_id}.execute-api.us-east-1.amazonaws.com"
    try:
        run_kwargs = {"extra_hosts": {"host.docker.internal": "10.0.0.9"}}
        mapped = emulated_hosts.add_to(run_kwargs, "host-gateway")
        assert name in mapped
        assert run_kwargs["extra_hosts"][name] == "host-gateway"
        assert run_kwargs["extra_hosts"]["host.docker.internal"] == "10.0.0.9"

        on_network = {}
        emulated_hosts.add_to(on_network, "172.18.0.2")
        assert on_network["extra_hosts"][name] == "172.18.0.2"
        assert "host.docker.internal" not in on_network["extra_hosts"]
    finally:
        _drop("us-east-1", rest_ids=[rest_id])


@pytest.mark.parametrize("create", ["rest_api", "http_api", "cfn_http_api"])
def test_running_container_learns_an_api_created_after_it_started(tracked, create):
    host_gateway = _FakeContainer("127.0.0.1\tlocalhost\n192.168.65.254\thost.docker.internal\n")
    on_network = _FakeContainer("127.0.0.1\tlocalhost\n")
    emulated_hosts.track(host_gateway, "host-gateway", emulated_hosts.hostnames())
    emulated_hosts.track(on_network, "172.18.0.2", emulated_hosts.hostnames())
    assert host_gateway.calls == [] and on_network.calls == []

    if create == "rest_api":
        api_id = _rest_api("us-east-1")
    elif create == "http_api":
        api_id = _http_api("us-east-1")
    else:
        with request_scope("000000000000", "us-east-1"):
            api_id, _attrs = provisioners._apigw_v2_api_create("Api", {"Name": "emulated", "ProtocolType": "HTTP"},
                                                                "emulated-hosts-stack")
    name = f"{api_id}.execute-api.us-east-1.amazonaws.com"
    try:
        assert f"192.168.65.254\t{name}" in host_gateway.hosts.splitlines()
        assert f"172.18.0.2\t{name}" in on_network.hosts.splitlines()
        assert host_gateway.hosts.startswith("127.0.0.1\tlocalhost\n")

        # A second refresh adds nothing twice.
        emulated_hosts.refresh()
        assert host_gateway.hosts.count(name) == 1
    finally:
        _drop("us-east-1", **({"rest_ids": [api_id]} if create == "rest_api" else {"http_ids": [api_id]}))


def test_a_removed_container_is_dropped(tracked):
    class Gone:
        id = "gone"

        def exec_run(self, *_a, **_k):
            raise RuntimeError("404 Client Error: Not Found (\"No such container: gone\")")

    emulated_hosts.track(Gone(), "host-gateway", emulated_hosts.hostnames())
    rest_id = _rest_api("us-east-1")
    try:
        assert "gone" not in tracked
    finally:
        _drop("us-east-1", rest_ids=[rest_id])
