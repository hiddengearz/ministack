"""AWS hostnames of emulated resources, as the containers MiniStack starts see them.

In-process: the stores are read directly and the Docker API is a fake, so
nothing here opens a socket or needs Docker. The Docker-backed proof is in
test_lambda.py.
"""

import io
import json
import tarfile
import threading

import pytest

from ministack.core import emulated_hosts
from ministack.core.responses import request_scope
from ministack.services import apigateway, apigateway_v1, lambda_svc
from ministack.services.cloudformation import provisioners

ACCOUNT = "000000000000"
OTHER_ACCOUNT = "111111111111"


class _FakeDockerApi:
    """The low-level Docker calls emulated_hosts makes: the hosts file is read with
    get_archive and appended to with exec, as a running container would answer."""

    def __init__(self):
        self.hosts = {}
        self.execs = {}
        self.gone = set()
        self.block = None

    def get_archive(self, cid, path):
        assert path == "/etc/hosts"
        if self.block is not None:
            self.block.wait(5)
        if cid in self.gone:
            raise RuntimeError(f'404 Client Error: Not Found ("No such container: {cid}")')
        data = self.hosts[cid].encode()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo("hosts")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        return iter([buf.getvalue()]), {"name": "hosts", "size": len(data)}

    def exec_create(self, cid, cmd, environment=None, user=None):
        exec_id = f"exec-{len(self.execs)}"
        self.execs[exec_id] = (cid, cmd, environment, user)
        return {"Id": exec_id}

    def exec_start(self, exec_id):
        cid, cmd, environment, _user = self.execs[exec_id]
        assert cmd == ["sh", "-c", 'printf "%s\\n" "$H" >> /etc/hosts']
        self.hosts[cid] += environment["H"] + "\n"
        return b""

    def exec_inspect(self, exec_id):
        return {"ExitCode": 0}


class _Container:
    def __init__(self, cid):
        self.id = cid


@pytest.fixture
def docker_api(monkeypatch):
    api = _FakeDockerApi()
    monkeypatch.setattr(emulated_hosts, "_containers", {})
    monkeypatch.setattr(emulated_hosts, "_docker_api", lambda: api)
    return api


def _rest_api(region, account=ACCOUNT, tags=None):
    with request_scope(account, region):
        status, _h, body = apigateway_v1._create_rest_api({"name": "emulated-hosts", "tags": tags or {}})
        emulated_hosts.wait_for_updates()
    assert status == 201, body
    return json.loads(body)["id"]


def _http_api(region, account=ACCOUNT):
    with request_scope(account, region):
        status, _h, body = apigateway._create_api({"name": "emulated-hosts", "protocolType": "HTTP"})
        emulated_hosts.wait_for_updates()
    assert status == 201
    return json.loads(body)["apiId"]


def _drop(region, rest_ids=(), http_ids=(), account=ACCOUNT):
    with request_scope(account, region):
        for api_id in rest_ids:
            apigateway_v1._delete_rest_api(api_id)
        for api_id in http_ids:
            apigateway._delete_api(api_id)


def test_hostnames_names_the_accounts_apis_and_function_urls_by_their_aws_names(docker_api):
    rest_id, http_id = _rest_api("eu-west-1"), _http_api("ap-southeast-2")
    other_id = _rest_api("eu-west-1", account=OTHER_ACCOUNT)
    url = "https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-west-2.on.aws/"
    with request_scope(ACCOUNT, "us-west-2"):
        lambda_svc._function_urls["emulated-hosts-fn"] = {"FunctionUrl": url}
    try:
        names = emulated_hosts.hostnames(ACCOUNT)
        assert f"{rest_id}.execute-api.eu-west-1.amazonaws.com" in names
        assert f"{http_id}.execute-api.ap-southeast-2.amazonaws.com" in names
        assert "abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-west-2.on.aws" in names
        # Another account's API is not disclosed to this account's containers.
        assert f"{other_id}.execute-api.eu-west-1.amazonaws.com" not in names
        assert f"{other_id}.execute-api.eu-west-1.amazonaws.com" in emulated_hosts.hostnames(OTHER_ACCOUNT)
    finally:
        _drop("eu-west-1", rest_ids=[rest_id])
        _drop("ap-southeast-2", http_ids=[http_id])
        _drop("eu-west-1", rest_ids=[other_id], account=OTHER_ACCOUNT)
        with request_scope(ACCOUNT, "us-west-2"):
            del lambda_svc._function_urls["emulated-hosts-fn"]


@pytest.mark.parametrize("name", [
    "abc\n6.6.6.6 sts.amazonaws.com.execute-api.us-east-1.amazonaws.com",
    "abc def.execute-api.us-east-1.amazonaws.com",
    "abc.example.com.execute-api.us-east-1.amazonaws.com",
    "abc.execute-api.us-east-1.amazonaws.com evil.example",
    "-abc.execute-api.us-east-1.amazonaws.com",
    "abc.lambda-url.us-east-1.on.aws.evil.example",
    "a_b.lambda-url.us-east-1.on.aws",
])
def test_a_name_that_is_not_an_invoke_or_function_url_host_is_never_written(name):
    assert not emulated_hosts.is_emulated_hostname(name)


@pytest.mark.parametrize("name", [
    "a1b2c3d4e5.execute-api.us-east-1.amazonaws.com",
    "cfn-pinned-api.execute-api.us-east-1.amazonaws.com",
    "a1b2c3d4e5.execute-api.cn-north-1.amazonaws.com.cn",
    "abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-west-2.on.aws",
])
def test_invoke_and_function_url_hosts_are_accepted(name):
    assert emulated_hosts.is_emulated_hostname(name)


def test_a_stored_name_that_fails_validation_is_left_out(docker_api):
    url = "https://abc\n6.6.6.6 evil.lambda-url.us-west-2.on.aws/"
    with request_scope(ACCOUNT, "us-west-2"):
        lambda_svc._function_urls["emulated-hosts-bad"] = {"FunctionUrl": url}
    try:
        assert not any("evil" in name or "\n" in name for name in emulated_hosts.hostnames(ACCOUNT))
    finally:
        with request_scope(ACCOUNT, "us-west-2"):
            del lambda_svc._function_urls["emulated-hosts-bad"]


def test_add_to_maps_names_to_the_gateway_and_keeps_explicit_entries(docker_api):
    rest_id = _rest_api("us-east-1")
    name = f"{rest_id}.execute-api.us-east-1.amazonaws.com"
    try:
        run_kwargs = {"extra_hosts": {"host.docker.internal": "10.0.0.9"}}
        mapped = emulated_hosts.add_to(run_kwargs, "host-gateway", ACCOUNT)
        assert name in mapped
        assert run_kwargs["extra_hosts"][name] == "host-gateway"
        assert run_kwargs["extra_hosts"]["host.docker.internal"] == "10.0.0.9"

        on_network = {}
        emulated_hosts.add_to(on_network, "172.18.0.2", ACCOUNT)
        assert on_network["extra_hosts"][name] == "172.18.0.2"
        assert "host.docker.internal" not in on_network["extra_hosts"]

        assert name not in emulated_hosts.add_to({}, "host-gateway", OTHER_ACCOUNT)
    finally:
        _drop("us-east-1", rest_ids=[rest_id])


@pytest.mark.parametrize("create", ["rest_api", "http_api", "cfn_http_api"])
def test_running_container_learns_an_api_created_after_it_started(docker_api, create):
    docker_api.hosts = {
        "gw": "127.0.0.1\tlocalhost\n192.168.65.254\thost.docker.internal\n",
        "net": "127.0.0.1\tlocalhost\n",
        "other": "127.0.0.1\tlocalhost\n192.168.65.254\thost.docker.internal\n",
    }
    emulated_hosts.track(_Container("gw"), "host-gateway", ACCOUNT, emulated_hosts.hostnames(ACCOUNT))
    emulated_hosts.track(_Container("net"), "172.18.0.2", ACCOUNT, emulated_hosts.hostnames(ACCOUNT))
    emulated_hosts.track(_Container("other"), "host-gateway", OTHER_ACCOUNT,
                         emulated_hosts.hostnames(OTHER_ACCOUNT))
    emulated_hosts.wait_for_updates()
    assert docker_api.execs == {}

    if create == "rest_api":
        api_id = _rest_api("us-east-1")
    elif create == "http_api":
        api_id = _http_api("us-east-1")
    else:
        with request_scope(ACCOUNT, "us-east-1"):
            api_id, _attrs = provisioners._apigw_v2_api_create("Api", {"Name": "emulated", "ProtocolType": "HTTP"},
                                                                "emulated-hosts-stack")
            emulated_hosts.wait_for_updates()
    name = f"{api_id}.execute-api.us-east-1.amazonaws.com"
    try:
        assert f"192.168.65.254\t{name}" in docker_api.hosts["gw"].splitlines()
        assert f"172.18.0.2\t{name}" in docker_api.hosts["net"].splitlines()
        assert docker_api.hosts["gw"].startswith("127.0.0.1\tlocalhost\n")
        # Only containers of the account that owns the API are told.
        assert name not in docker_api.hosts["other"]

        # A second refresh adds nothing twice.
        with request_scope(ACCOUNT, "us-east-1"):
            emulated_hosts.refresh()
        emulated_hosts.wait_for_updates()
        assert docker_api.hosts["gw"].count(name) == 1
    finally:
        _drop("us-east-1", **({"rest_ids": [api_id]} if create == "rest_api" else {"http_ids": [api_id]}))


def test_a_container_update_does_not_hold_the_registry_while_docker_answers(docker_api):
    rest_id = _rest_api("us-east-1")
    docker_api.hosts = {"slow": "127.0.0.1\tlocalhost\n192.168.65.254\thost.docker.internal\n",
                        "fast": "127.0.0.1\tlocalhost\n"}
    docker_api.block = threading.Event()
    emulated_hosts.track(_Container("slow"), "host-gateway", ACCOUNT, [])
    try:
        # The slow container's update runs on the background worker; registering
        # another container and refreshing return at once.
        done = threading.Event()

        def register():
            emulated_hosts.track(_Container("fast"), "host-gateway", ACCOUNT, emulated_hosts.hostnames(ACCOUNT))
            with request_scope(ACCOUNT, "us-east-1"):
                emulated_hosts.refresh()
            done.set()

        threading.Thread(target=register, daemon=True).start()
        assert done.wait(2)
    finally:
        docker_api.block.set()
        emulated_hosts.wait_for_updates()
        _drop("us-east-1", rest_ids=[rest_id])
    assert f"{rest_id}.execute-api.us-east-1.amazonaws.com" in docker_api.hosts["slow"]


def test_a_hosts_file_over_the_size_cap_is_not_read(docker_api, monkeypatch):
    monkeypatch.setattr(emulated_hosts, "_MAX_HOSTS_BYTES", 64)
    docker_api.hosts = {"big": "127.0.0.1\tlocalhost\n" * 20 + "192.168.65.254\thost.docker.internal\n"}
    emulated_hosts.track(_Container("big"), "host-gateway", ACCOUNT, [])
    rest_id = _rest_api("us-east-1")
    try:
        assert docker_api.execs == {}
    finally:
        _drop("us-east-1", rest_ids=[rest_id])


def test_a_removed_container_is_dropped(docker_api):
    docker_api.hosts = {"gone": ""}
    docker_api.gone.add("gone")
    emulated_hosts.track(_Container("gone"), "host-gateway", ACCOUNT, emulated_hosts.hostnames(ACCOUNT))
    rest_id = _rest_api("us-east-1")
    try:
        assert "gone" not in emulated_hosts._containers
    finally:
        _drop("us-east-1", rest_ids=[rest_id])
