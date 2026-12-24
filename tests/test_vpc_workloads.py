# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""Docker traffic through the same bridge as ECS. No live AWS account."""
import asyncio
import io
import json
import time
import uuid
import zipfile
from unittest.mock import Mock

import pytest
from test_vpc_network import IMAGE, ec2_action, group, permission, reaches, run_python
from test_vpc_network import launch as launch
from test_vpc_network import subnet as subnet

from ministack.core import vpc_network as net
from ministack.core.responses import get_account_id, request_scope
from ministack.services import bedrock_agentcore as ac
from ministack.services import ec2, ecs
from ministack.services import lambda_svc as fn


@pytest.fixture(scope="session")
def reset_server():
    """Local scoped service records only."""


SERVER = """
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import time
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        if body == b'garbage':
            self.wfile.write(b'invalid\\r\\n')
        elif body == b'stall':
            time.sleep(30)
        elif body == b'redirect':
            self.send_response(302)
            self.send_header('Location','http://127.0.0.1:4566/')
            self.end_headers()
        elif body in (b'headers', b'body'):
            self.wfile.write(b'HTTP/1.1 200 OK\\r\\n' + (b'X: ' if body == b'headers' else b'\\r\\n'))
            while True: self.wfile.write(b'x'*8192)
        else:
            self.do_GET()
            self.wfile.write(body)
            if body == b'stream':
                time.sleep(.3)
                self.wfile.write(b' done')
ThreadingHTTPServer(('0.0.0.0',8080),Handler).serve_forever()
"""


# The traffic tests also need a plain TCP port open for security group probes.
TRAFFIC_PORT = """
import socket, threading
sock = socket.create_server(("", 8080))
def accept():
    while True:
        sock.accept()[0].close()
threading.Thread(target=accept, daemon=True).start()
"""

IMAGE_RUNTIME = """
import http.client, json, os
# The image sets PYTHONOPTIMIZE, which strips assert.
def check(ok, *detail):
    if not ok:
        raise RuntimeError(detail)
address = os.environ["AWS_LAMBDA_RUNTIME_API"]
check(address == "127.0.0.1:9001" == os.environ["AWS_LAMBDA_METADATA_API"], address)
conn = http.client.HTTPConnection(address)
conn.request("GET", "/2026-01-15/metadata/execution-environment",
             headers={"Authorization": "Bearer " + os.environ["AWS_LAMBDA_METADATA_TOKEN"]})
check(json.load(conn.getresponse())["AvailabilityZoneID"])
base = "/2018-06-01/runtime/invocation/"
count = 0
while True:
    conn.request("GET", base + "next")
    response = conn.getresponse()
    path = base + response.headers["Lambda-Runtime-Aws-Request-Id"]
    event = json.load(response)
    count += 1
    if event == "error":
        conn.request("POST", path + "/error", json.dumps({"errorType": "ValueError", "errorMessage": "boom"}))
    elif event == "stream":
        conn.request("POST", path + "/response", iter([b"one", b"two"]),
                     {"Lambda-Runtime-Function-Response-Mode": "streaming"}, encode_chunked=True)
    else:
        conn.request("POST", path + "/response", json.dumps([event, count]))
    result = conn.getresponse()
    check(result.status == 202, result.read())
"""


@pytest.fixture
def image_config(subnet):
    return dict(FunctionName="isolated", FunctionArn=fn._func_arn("isolated"), PackageType="Image",
                Role=f"arn:aws:iam::{get_account_id()}:role/Worker", ImageUri=IMAGE,
                ImageConfig={"EntryPoint": ["python"], "Command": ["-c", IMAGE_RUNTIME]},
                VpcConfig={"SubnetIds": [subnet], "SecurityGroupIds": ["sg-workload"]}, Timeout=5)


@pytest.fixture
def workload(launch, monkeypatch, image_config):
    client = ecs._docker
    monkeypatch.setattr(ac, "_docker", client)
    monkeypatch.setattr(fn, "_cached_docker_client", client)
    monkeypatch.setattr(fn, "_warm_pool", {})
    monkeypatch.setattr(ac, "_containers", {})
    monkeypatch.setenv("AGENTCORE_CODE_INTERPRETER_IMAGE", IMAGE)
    # Supply a test entrypoint without building an image.
    manager = type(client.containers)
    create = manager.create

    def create_server(self, *args, **kwargs):
        if "ministack.agentcore.runtime" in kwargs.get("labels", {}) and not kwargs.get("entrypoint"):
            kwargs.update(entrypoint=["python"], command=["-c", SERVER])
        return create(self, *args, **kwargs)

    monkeypatch.setattr(manager, "create", create_server)
    sg = group("sg-workload")
    role = f"arn:aws:iam::{get_account_id()}:role/Worker"
    vpc = {"subnets": ["subnet-a"], "securityGroups": [sg]}
    runtime = dict(agentRuntimeId="runtime", agentRuntimeVersion="1", roleArn=role,
                   metadataConfiguration={"requireMMDSV2": True},
                   agentRuntimeArtifact={"containerConfiguration": {"containerUri": IMAGE}},
                   networkConfiguration={"networkMode": "VPC", "networkModeConfig": vpc})
    runtime["agentRuntimeArn"] = ac._runtime_arn("runtime")
    ac._runtimes["runtime"] = runtime
    interpreter = dict(codeInterpreterId="ci-1234567890", executionRoleArn=role,
                       networkConfiguration={"networkMode": "VPC", "vpcConfig": vpc})
    ac._code_interpreters[interpreter["codeInterpreterId"]] = interpreter

    def start(kind):
        if kind == "runtime":
            return ac._runtime_container(runtime, str(uuid.uuid4()))
        if kind == "interpreter":
            status, _, body = ac._start_code_interpreter_session(interpreter["codeInterpreterId"], b"{}")
            if status != 200:
                raise RuntimeError(body.decode())
            box = ac._ci_containers[ac._ci_key(json.loads(body)["sessionId"])]
            box.exec_run(["python", "-c", SERVER], detach=True)
            return box
        image_config["ImageConfig"]["Command"] = ["-c", TRAFFIC_PORT + IMAGE_RUNTIME]
        for count in (1, 2):
            with request_scope("111122223333", "us-west-2"):
                result = fn._execute_function({"config": image_config}, {"ok": True})
            if result.get("error"):
                raise RuntimeError(str(result))
            assert result["body"] == [{"ok": True}, count]
        entries, = fn._warm_pool.values()
        entry, = entries
        return entry["container"]

    try:
        yield start
    finally:
        ac._ci_forget_sessions(interpreter["codeInterpreterId"])
        ac._stop_container("runtime")
        fn._pool_clear_all()


KINDS = ["runtime", "interpreter", "lambda"]


@pytest.mark.data_plane
@pytest.mark.parametrize("kind", KINDS)
def test_workload_traffic(workload, launch, kind):
    peer = group("sg-peer")
    box = workload(kind)
    eni, = ec2._network_interfaces.values()
    assert eni["InterfaceType"] == ("lambda" if kind == "lambda" else "agentic_ai")
    assert eni["RequesterManaged"]
    assert box.attrs["HostConfig"]["NetworkMode"].startswith("container:")
    assert not box.attrs["HostConfig"]["PortBindings"]
    other, task, arn = launch([peer])
    ip = eni["PrivateIpAddress"]
    assert reaches(box, "127.0.0.1")
    for address, port in [("1.1.1.1", 443), ("172.31.100.1", 4566), ("169.254.170.2", 80)]:
        assert not reaches(box, address, port)
    gateway = ecs._docker.containers.run(
        IMAGE, entrypoint=["python", "-m", "hypercorn"], detach=True,
        command=["ministack.app:app", "--bind", "0.0.0.0:4566"])
    try:
        gateway.reload()
        address = gateway.attrs["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]
        deadline = time.monotonic() + 20
        while not reaches(gateway, address, 4566):
            assert time.monotonic() < deadline
        assert not reaches(box, address, 4566)
        assert not reaches(box, gateway.attrs["NetworkSettings"]["Networks"]["bridge"]["Gateway"], 4566)
    finally:
        gateway.remove(force=True, v=True)
    assert not reaches(other, "169.254.169.254", 80)
    assert reaches(box, "169.254.169.254", 80) == (kind != "lambda")
    for src, dst, gid, source in [(other, ip, "sg-workload", peer),
                                  (box, task["PrivateIpAddress"], peer, "sg-workload")]:
        args = dict(GroupId=gid, **permission(source))
        assert not reaches(src, dst)
        ec2_action("AuthorizeSecurityGroupIngress", **args)
        assert reaches(src, dst)
        ec2_action("RevokeSecurityGroupIngress", **args)
        assert not reaches(src, dst)
    ec2_action("CreateVpcEndpoint", VpcId=eni["VpcId"], ServiceName="com.amazonaws.us-east-1.logs",
               VpcEndpointType="Interface", PrivateDnsEnabled="true",
               **{"SubnetId.1": "subnet-a", "SecurityGroupId.1": peer})
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=peer, **permission("sg-workload", 443))
    run_python(box, """
import boto3, os, sys
assert 'AWS_ENDPOINT_URL' not in os.environ
assert 'host.docker.internal' not in open('/etc/hosts').read()
if sys.argv[1]=='lambda':
    assert os.environ['AWS_ACCESS_KEY_ID'].startswith('ASIA') and os.environ['AWS_SESSION_TOKEN']
assert boto3.client('logs',region_name='us-east-1').describe_log_groups()['ResponseMetadata']['HTTPStatusCode']==200
""", kind)
    with request_scope("111122223333", "us-west-2"):
        if kind == "lambda":
            next(iter(fn._warm_pool.values()))[0]["last_used"] = 0
            fn._pool_evict_idle()
        elif kind == "interpreter":
            record, = ac._ci_sessions.all_values()
            record["_expiresAt"] = 0
            ac._ci_expire()
        else:
            box._ministack_last_used = 0
            box._ministack_idle_timeout = 0
            ac._reap_expired_sessions()
    assert eni["NetworkInterfaceId"] not in ec2._network_interfaces


@pytest.mark.data_plane
def test_lambda_image_runtime_api(workload, launch, image_config):
    func = {"config": image_config}
    event = {"ResponseURL": "http://localhost:4751/callback"}
    result = fn._execute_function(func, event)
    assert result["body"] == [event, 1], result
    entries, = fn._warm_pool.values()
    box = entries[0]["container"]
    holder = box._vpc_workload.holder
    api = fn._image_runtime_apis[box.id]
    assert reaches(box, "127.0.0.1", 9001)
    assert not reaches(box, "127.0.0.1", 8080)
    assert not reaches(box, "127.0.0.1", 4751)
    assert not box.attrs["HostConfig"]["PortBindings"]
    peer = group("sg-other")
    other, _, _ = launch([peer])
    ec2_action("AuthorizeSecurityGroupIngress", GroupId="sg-workload", **permission(peer, 9001))
    assert not reaches(other, box._vpc_workload.eni["PrivateIpAddress"], 9001)
    result = fn._execute_function(func, "error")
    assert result["function_error"] == "Unhandled"
    assert result["body"] == {"errorType": "ValueError", "errorMessage": "boom"}

    async def stream():
        chunks = []
        live = fn._LiveResponse()
        first = await live.start(fn._execute_lambda_request(func, "stream", str(uuid.uuid4()), live, "test"))

        async def send(msg):
            chunks.append(msg["body"])

        await live.body(first, lambda chunk: chunk).runner(send, None)
        return chunks

    assert asyncio.run(stream()) == [b"one", b"two", b""]
    assert fn._execute_function(func, "warm")["body"] == ["warm", 4]
    assert api.relay.thread.is_alive()
    fn._pool_clear_all()
    assert box.id not in fn._image_runtime_apis
    assert not api.relay.thread.is_alive() and api.relay.sock.fileno() == -1
    assert not ecs._docker.containers.list(all=True, filters={"id": holder.id})


@pytest.mark.data_plane
@pytest.mark.parametrize("kind", KINDS)
def test_failed_workload_attach(workload, kind, monkeypatch):
    fail = Mock(side_effect=RuntimeError("attachment failed"))
    monkeypatch.setattr(net, "_connect", fail)
    with pytest.raises(RuntimeError, match="attachment failed"):
        workload(kind)
    fail.assert_called_once()
    assert not ec2._network_interfaces
    assert not ecs._docker.containers.list(all=True, filters={"label": [
        f"{net.container_reaper.INSTANCE_LABEL}={net.container_reaper.instance_id()}"]})


def test_lambda_no_local_fallback(subnet, monkeypatch):
    monkeypatch.setattr(fn, "LAMBDA_EXECUTOR", "local")
    monkeypatch.setattr(fn, "LAMBDA_STRICT", False)
    worker = Mock(side_effect=AssertionError("host execution"))
    monkeypatch.setattr(fn, "_execute_function_warm", worker)
    config = dict(FunctionName="deny", Runtime="python3.13", VpcConfig={"SubnetIds": [subnet]})
    result = fn._execute_function({"config": config}, {})
    assert result["service_error"] and "Docker" in result["body"]["message"]
    worker.assert_not_called()


@pytest.mark.data_plane
def test_runtime_service_and_metadata(workload, monkeypatch):
    first, second = workload("runtime"), workload("runtime")
    target = first._ministack_invocations_url
    ip = list(ec2._network_interfaces.values())[1]["PrivateIpAddress"]
    assert not reaches(first, ip)
    assert not reaches(first, "127.0.0.1", 4566)
    assert reaches(second, "127.0.0.1")
    token = run_python(first, """
import urllib.request as u
url='http://169.254.169.254/latest/'
try: u.urlopen(url+'meta-data/iam/security-credentials/')
except u.HTTPError as e: assert e.code==401
else: raise AssertionError()
print(u.urlopen(u.Request(url+'api/token',method='PUT',
 headers={'X-aws-ec2-metadata-token-ttl-seconds':'60'})).read().decode())
""")
    run_python(second, """
import sys,urllib.request as u
try: u.urlopen(u.Request('http://169.254.169.254/latest/meta-data/iam/security-credentials/',
 headers={'X-aws-ec2-metadata-token':sys.argv[1]}))
except u.HTTPError as e: assert e.code==401
else: raise AssertionError()
""", token.decode())

    def invoke(url, body):
        return ac._invoke_container(url, body, {}, "application/json", "session")

    async def collect(response):
        chunks = []
        async def send(msg):
            chunks.append(msg["body"])
        await response.runner(send, None)
        return chunks

    from ministack.core import vpc_service
    monkeypatch.setattr(vpc_service, "HEADER_TIMEOUT", 2)
    monkeypatch.setattr(vpc_service, "MAX_BODY", 262144)
    for payload in (b"redirect", b"stall", b"headers", b"garbage"):
        assert invoke(target, payload)[0] == 424
    chunks = asyncio.run(collect(invoke(target, b"body")[2]))
    assert sum(map(len, chunks)) <= 262144 and (not chunks or chunks[-1])
    response = invoke(second._ministack_invocations_url, b"stream")
    assert response[0] == 200
    assert asyncio.run(collect(response[2])) == [b"stream", b" done", b""]


@pytest.mark.data_plane
def test_interpreter_metadata_needs_a_token_and_names_execution_role(workload):
    run_python(workload("interpreter"), """
import json,urllib.request as u
url='http://169.254.169.254/latest/'
try: u.urlopen(url+'meta-data/iam/security-credentials/')
except u.HTTPError as e: assert e.code==401
else: raise AssertionError()
token=u.urlopen(u.Request(url+'api/token',method='PUT',headers={'X-aws-ec2-metadata-token-ttl-seconds':'60'})).read()
get=lambda p: u.urlopen(u.Request(url+'meta-data/iam/security-credentials/'+p,
 headers={'X-aws-ec2-metadata-token':token.decode()})).read().decode()
assert get('')=='execution_role'
assert json.loads(get('execution_role'))['Token']
""")


@pytest.mark.data_plane
def test_runtime_owner_command_stop_and_subnets(workload):
    runtime = ac._runtimes["runtime"]
    ec2._subnets["subnet-b"] = dict(ec2._subnets["subnet-a"], SubnetId="subnet-b", CidrBlock="172.31.101.0/28")
    runtime["networkConfiguration"]["networkModeConfig"]["subnets"].append("subnet-b")
    arn = runtime["agentRuntimeArn"]
    headers = {"x-amzn-bedrock-agentcore-runtime-session-id": str(uuid.uuid4())}

    async def collect(response):
        chunks = []
        async def send(msg):
            chunks.append(msg["body"])
        await response.runner(send, None)
        return b"".join(chunks)

    with request_scope("111122223333", "us-west-2"):
        status, _, response = ac._invoke_agent_runtime(arn, headers, b"stream")
        assert status == 200 and asyncio.run(collect(response)) == b"stream done"
        status, _, response = ac._invoke_agent_runtime_command(arn, headers, b'{"command":"echo command-ok"}')
        assert status == 200 and b"command-ok" in asyncio.run(collect(response))
        assert not ec2._network_interfaces
    workload("runtime")
    assert {e["SubnetId"] for e in ec2._network_interfaces.values()} == {"subnet-a", "subnet-b"}
    with request_scope("111122223333", "us-west-2"):
        assert ac._stop_runtime_session(arn, headers, b"")[0] == 200
    assert len(ec2._network_interfaces) == 1
    ac._delete_agent_runtime("runtime")
    assert not ec2._network_interfaces


@pytest.mark.data_plane
def test_lambda_zip_version(workload, monkeypatch, tmp_path):
    monkeypatch.setattr(fn, "LAMBDA_EXECUTOR", "docker")
    # Flags could undo the isolation, so they don't apply here.
    monkeypatch.setattr(fn, "LAMBDA_DOCKER_FLAGS", "--network=host --privileged --add-host=ministack:10.0.0.1 -e LEAK=1")
    monkeypatch.setattr(fn, "_DOCKER_EXTRACT_CACHE", str(tmp_path))
    monkeypatch.setattr(fn, "_docker_extract_dirs", {})
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as archive:
        archive.writestr("index.py", """
import os
def handler(event, context):
    assert 'AWS_ENDPOINT_URL' not in os.environ and 'LEAK' not in os.environ
    assert 'ministack' not in open('/etc/hosts').read()
    return [event, os.environ['AWS_REGION'], os.getpid()]
""")
    config = dict(FunctionName="versioned", FunctionArn=fn._func_arn("versioned") + ":1", Version="1",
                  Runtime="python3.13", Handler="index.handler", Timeout=20, MemorySize=256,
                  Role=f"arn:aws:iam::{get_account_id()}:role/Worker",
                  VpcConfig={"SubnetIds": ["subnet-a"], "SecurityGroupIds": ["sg-workload"]})
    version = {"config": config, "code_zip": code.getvalue()}
    fn._functions["versioned"] = {"versions": {"1": version}}
    try:
        result = fn._execute_function(version, "hello")
        assert not result.get("error"), result
        assert result["body"][:2] == ["hello", "us-east-1"], result
        box, = [e["container"] for entries in fn._warm_pool.values() for e in entries
                if getattr(e["container"], "_vpc_workload", None)]
        box.reload()
        assert box.attrs["HostConfig"]["NetworkMode"] == f"container:{box._vpc_workload.holder.id}"
        assert not box.attrs["HostConfig"]["Privileged"]
        eni, = ec2._network_interfaces.values()
        assert fn._execute_function(version, "hello")["body"] == result["body"]
        assert list(ec2._network_interfaces.values()) == [eni]
        assert fn._delete_function("versioned", {}, "1")[0] == 204
        assert not ec2._network_interfaces
    finally:
        fn._functions.pop("versioned", None)


@pytest.mark.data_plane
def test_shared_vpc_and_independent_cleanup(workload, launch):
    task, _, _ = launch([group("sg-ecs")])
    runtime = workload("runtime")
    interpreter = workload("interpreter")
    function = workload("lambda")
    addresses = {box._vpc_workload.eni["PrivateIpAddress"] for box in (runtime, interpreter, function)}
    assert len(addresses) == 3 and len(ec2._network_interfaces) == 4
    ip = function._vpc_workload.eni["PrivateIpAddress"]
    assert not reaches(runtime, ip)
    ec2_action("AuthorizeSecurityGroupIngress", GroupId="sg-workload", **permission("sg-workload"))
    assert reaches(runtime, ip) and reaches(interpreter, ip)
    assert not reaches(task, ip)
    record, = ac._ci_sessions.values()
    assert ac._stop_code_interpreter_session(record["codeInterpreterIdentifier"],
                                             {"sessionId": [record["sessionId"]]})[0] == 200
    assert len(ec2._network_interfaces) == 3
    ac._stop_container("runtime")
    fn._pool_clear_all()
    assert len(ec2._network_interfaces) == 1
    assert reaches(task, "127.0.0.1")
