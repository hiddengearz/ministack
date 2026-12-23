# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""Local CodeBuild execution, without an AWS account or a shared gateway."""
import base64
import io
import json
import subprocess
import time
from unittest.mock import Mock

import pytest
import yaml
from test_vpc_network import IMAGE, ec2_action, group, permission, reaches
from test_vpc_network import launch as launch
from test_vpc_network import subnet as subnet

from ministack.core import vpc_network
from ministack.core.responses import get_account_id
from ministack.services import cloudwatch_logs, ec2, ecr, ecs
from ministack.services import codebuild as cb

PASSWORD = "registry-password"


@pytest.fixture(scope="session")
def reset_server():
    pass


def spec(*commands):
    return {"version": 0.2, "phases": {"build": {"commands": list(commands)}}}


@pytest.fixture
def project(subnet, monkeypatch):
    monkeypatch.setattr(cb, "EXECUTE_BUILDS", True)
    cb._create_project(dict(name="sample", source=dict(type="NO_SOURCE", buildspec=yaml.safe_dump(spec("echo hello"))),
                            vpcConfig=dict(vpcId=ec2._DEFAULT_VPC_ID, subnets=[subnet], securityGroupIds=[group("sg-build")]),
                            logsConfig=dict(cloudWatchLogs=dict(status="ENABLED", groupName="builds", streamName="ci"))))
    yield cb._projects["sample"]
    cb.reset()


def start(**kwargs):
    result = cb._start_build(dict(projectName="sample", **kwargs))
    initial = json.loads(result[2])["build"]
    assert initial["buildStatus"] == "IN_PROGRESS" and initial["currentPhase"] == "QUEUED"
    return cb._builds[initial["id"]]


def wait(build, condition=lambda b: b["buildComplete"]):
    deadline = time.monotonic() + 120
    while not condition(build):
        assert time.monotonic() < deadline, build["phases"]
        time.sleep(.1)
    return build["buildStatus"]


def output(build):
    stream = build["logs"]["streamName"]
    return "\n".join(e["message"] for e in cloudwatch_logs._log_groups["builds"]["streams"][stream]["events"])


@pytest.mark.parametrize("extra,field", [
    ({"artifacts": {}}, "artifacts"), ({"cache": {}}, "cache"), ({"reports": {}}, "reports"),
    ({"run-as": "user"}, "run-as"), ({"batch": {}}, "batch"), ({"version": 0.1}, "version"),
    ({"env": {"parameter-store": {}}}, "parameter-store"), ({"env": {"secrets-manager": {}}}, "secrets-manager"),
    ({"env": {"shell": "cmd"}}, "shell"), ({"phases": {"build": {"commands": "exit"}}}, "commands"),
    ({"phases": {"post_build": {"on-failure": "RETRY"}}}, "on-failure"),
    ({"phases": {"install": {"runtime-versions": {}}}}, "runtime-versions"),
])
def test_refuse_spec_before_provisioning(project, extra, field, monkeypatch):
    docker = Mock()
    monkeypatch.setattr(cb, "_get_docker", docker)
    build = start(buildspecOverride=yaml.safe_dump({**spec("echo early"), **extra}))
    assert wait(build) == "FAULT"
    assert field in str(build["phases"][-2]["contexts"])
    docker.assert_not_called()


@pytest.mark.parametrize("overrides,field", [
    (dict(sourceTypeOverride="S3"), "source"), (dict(cacheOverride=dict(type="LOCAL")), "cache"),
    (dict(artifactsOverride=dict(type="S3")), "artifacts"), (dict(debugSessionEnabled=True), "debugSessionEnabled"),
    (dict(environmentVariablesOverride=[dict(type="PARAMETER_STORE", name="X", value="x")]), "PARAMETER_STORE"),
])
def test_refuse_project(project, overrides, field):
    build = start(**overrides)
    assert wait(build) == "FAULT"
    assert field in str(build["phases"][-2]["contexts"])


@pytest.mark.parametrize("action", ["CONTINUE", "ABORT"])
def test_shell(project, action):
    from ministack.core.codebuild_runner import parse, script
    project["source"]["buildspec"] = f"""
version: 0.2
env:
  shell: bash
  variables: {{X: spec}}
phases:
  install:
    commands: ['x="$X"; cd /', 'false', 'echo skipped']
    on-failure: {action}
    finally: ['echo "$x:$PWD:$CODEBUILD_BUILD_SUCCEEDING"']
  pre_build:
    commands: ['echo next']
  build:
    commands: ['echo build']
  post_build:
    finally: ['echo end']
"""
    shell, env, phases = parse(project)
    result = subprocess.run([shell, "-c", script(phases)], env=env, capture_output=True, text=True)
    assert result.stdout.splitlines() == ["spec:/:0"] + (["next", "build", "end"] if action == "CONTINUE" else [])
    assert "FAIL" in result.stderr


def _run(project, commands, **build):
    from ministack.core.codebuild_runner import parse, script
    project["source"]["buildspec"] = yaml.safe_dump(dict(version=0.2, env=dict(shell="bash"), phases=dict(
        build=dict(commands=commands, **build), post_build=dict(commands=["echo post:$CODEBUILD_BUILD_SUCCEEDING"]))))
    shell, env, phases = parse(project)
    return subprocess.run([shell, "-c", script(phases)], env=env, capture_output=True, text=True)


def test_post_build_after_a_failed_build(project):
    assert _run(project, ["true"]).stdout == "post:1\n"
    result = _run(project, ["false"])
    assert result.stdout == "post:0\n" and "FAIL commands 0 1" in result.stderr
    assert _run(project, ["false"], **{"on-failure": "ABORT"}).stdout == ""


def test_set_e_applies_inside_a_command(project):
    result = _run(project, ["set -euo pipefail", "for i in 1 2; do false; echo missed; done"])
    assert "missed" not in result.stdout and "FAIL commands 1 1" in result.stderr


def test_split_log_lines():
    from ministack.core.codebuild_vpc import Job
    job, lines = Job.__new__(Job), []
    job.build, job.emit = dict(phases=[], currentPhase="BUILD"), lines.append
    assert job._read([(1, b"hel"), (1, b"lo\r\nwor"), (2, b"DO"), (1, b"ld"), (2, b"NE\n")], {}) == "SUCCEEDED"
    assert lines == ["hello", "world"]


@pytest.mark.parametrize("data", [b"x" * 5000, b"BUILD\n" * 50, b"junk\n"])
def test_control_records_are_bounded(data):
    from ministack.core.codebuild_vpc import Job
    job = Job.__new__(Job)
    job.build = dict(phases=[dict(startTime=0)], currentPhase="BUILD")
    with pytest.raises(RuntimeError, match="control record"):
        job._read([(2, data)], {"build": {"commands": ["true"]}})


def test_image_in_another_account_needs_its_repository_policy(project, monkeypatch):
    from ministack import app
    from ministack.core.responses import request_scope
    monkeypatch.setattr(app, "AUTH", True)
    load = Mock(return_value=None)
    monkeypatch.setattr(ecr, "load_held_image", load)
    client = Mock()
    client.info.return_value = dict(Architecture="aarch64", NCPU=1, MemTotal=1 << 30)
    monkeypatch.setattr(cb, "_get_docker", lambda: client)
    with request_scope("210987654321", "us-east-1"):
        ecr._create_repository(dict(repositoryName="private"))
    build = start(imageOverride="210987654321.dkr.ecr.us-east-1.amazonaws.com/private:latest")
    assert wait(build) == "FAULT" and "repository policy" in str(build["phases"])
    with request_scope("210987654321", "us-east-1"):
        ecr._repo_policies["private"] = json.dumps(dict(Statement=[dict(
            Effect="Allow", Principal=dict(AWS="arn:aws:iam::210987654321:root"), Action="ecr:*")]))
    build = start(imageOverride="210987654321.dkr.ecr.us-east-1.amazonaws.com/private:latest",
                  serviceRoleOverride="arn:aws:iam::210987654321:role/theirs")
    assert wait(build) == "FAULT" and "role in the workload account" in str(build["phases"])
    load.assert_not_called()


def test_no_fallback(project, monkeypatch):
    monkeypatch.setattr(cb, "_execute_build", Mock())
    monkeypatch.setattr(cb, "_get_docker", lambda: None)
    build = start()
    assert wait(build) == "FAULT"
    assert "Docker" in str(build["phases"][-2]["contexts"])
    cb._execute_build.assert_not_called()


@pytest.fixture(scope="module")
def images():
    import docker
    client = docker.from_env()
    tag = "ministack-codebuild-test"
    for name, base, packages in [("base", "alpine:3", "curl"), ("runner", "docker:27-dind", "bash python3 curl")]:
        data = f"FROM {base}\nRUN apk add --no-cache {packages}\n"
        client.images.build(fileobj=io.BytesIO(data.encode()), tag=tag + ":" + name, rm=True)
    yield tag
    client.close()


@pytest.fixture
def runner(project, launch, images, monkeypatch):
    monkeypatch.setattr(cb, "_docker", ecs._docker)
    project["environment"].update(image=images + ":runner", privilegedMode=True,
                                  environmentVariables=[dict(name="MSG", value="project")])
    yield project
    cb.reset()


def clean(build):
    assert build["networkInterface"]["networkInterfaceId"] not in ec2._network_interfaces
    assert not ecs._docker.containers.list(all=True, filters={"label": "ministack.codebuild.build=" + build["id"]})


@pytest.mark.data_plane
def test_plain_runner(runner):
    doc = spec('test "$MSG" = override', 'test "$PWD" = "$CODEBUILD_SRC_DIR"', 'test ! -S /var/run/docker.sock',
               'test -z "$AWS_ENDPOINT_URL$AWS_ACCESS_KEY_ID"', 'echo "$CODEBUILD_BUILD_ID"', "false", "echo skipped")
    doc["env"] = {"variables": {"MSG": "spec"}, "shell": "bash"}
    doc["phases"]["build"]["finally"] = ['echo "cleanup $CODEBUILD_BUILD_SUCCEEDING"']
    build = start(buildspecOverride=yaml.safe_dump(doc), privilegedModeOverride=False,
                  environmentVariablesOverride=[dict(name="MSG", value="override")])
    assert wait(build) == "FAILED", build["phases"]
    assert build["logs"]["streamName"].startswith("ci/")
    assert build["id"] in output(build) and "cleanup 0" in output(build) and "skipped" not in output(build)
    phase = next(p for p in build["phases"] if p["phaseType"] == "BUILD")
    assert "false" in phase["contexts"][0]["message"] and phase["durationInSeconds"] >= 0
    clean(build)


@pytest.mark.data_plane
def test_attach_failure(runner, monkeypatch):
    monkeypatch.setattr(vpc_network, "_connect", Mock(side_effect=RuntimeError("attachment failed")))
    build = start()
    assert wait(build) == "FAULT"
    assert "attachment failed" in str(build["phases"])
    assert not ec2._network_interfaces


@pytest.fixture
def registry(runner, images, monkeypatch):
    sg = group("sg-registry")
    for name in ("ecr.api", "ecr.dkr"):
        ec2_action("CreateVpcEndpoint", VpcId=ec2._DEFAULT_VPC_ID, ServiceName="com.amazonaws.us-east-1." + name,
                   VpcEndpointType="Interface", PrivateDnsEnabled="true",
                   **{"SubnetId.1": "subnet-a", "SecurityGroupId.1": sg})
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=sg, **permission("sg-build", 443))
    ecr._ptc_store("base", "latest", *ecr._ptc_saved_blobs(ecs._docker.images.get(images + ":base").save()))
    ecr._create_repository(dict(repositoryName="result"))
    token = base64.b64encode(f"AWS:{PASSWORD}".encode()).decode()
    monkeypatch.setitem(ecr._endpoint_tokens, token, (get_account_id(), time.time() + 600))
    return get_account_id() + ".dkr.ecr.us-east-1.amazonaws.com"


def login(registry):
    return f"echo {PASSWORD} | docker login -u AWS --password-stdin {registry}"


@pytest.mark.data_plane
def test_inner_docker(registry):
    commands = [
        'curl -fsS "http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" | grep -q RoleArn',
        login(registry), f"docker pull {registry}/base",
        f"cat > Dockerfile <<'EOF'\nFROM {registry}/base\nRUN curl -fsS -u AWS:{PASSWORD} https://{registry}/v2/\n"
        "RUN grep -q 'NoNewPrivs:.0' /proc/self/status && grep -q 'Seccomp:.2' /proc/self/status\n"
        "RUN ! mount -t tmpfs none /mnt\nEOF",
        f"docker build --progress=plain -t {registry}/result .", f"docker push {registry}/result",
    ]
    build = start(buildspecOverride=yaml.safe_dump(spec(*commands)))
    assert wait(build) == "SUCCEEDED", str(build["phases"]) + output(build)
    digest = json.loads(ecr._describe_images({"repositoryName": "result"})[2])["imageDetails"][0]["imageDigest"]
    assert digest in output(build)
    clean(build)


@pytest.mark.data_plane
def test_tls_layers(registry):
    # Pre-create the two ordinary Docker mount points. Creating and removing
    # them at RUN time would change /etc's mtime even without CA injection.
    commands = [
        login(registry), f"docker pull {registry}/base",
        f"""cat > Dockerfile <<'EOF'
FROM {registry}/base
COPY Dockerfile /etc/hosts
COPY Dockerfile /etc/resolv.conf
EOF""",
        "docker build -t prepared .",
        "printf 'FROM prepared\nRUN echo ok > /result && touch -t 202001010000 /result\n' > Dockerfile",
        """compare() {
    docker build --no-cache --build-arg SOURCE_DATE_EPOCH=1577836800 -t compare . &&
    docker save compare | python3 -c '
import json, pathlib, sys, tarfile
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tar:
    blobs = {item.name: tar.extractfile(item).read() for item in tar if item.isfile()}
entry = json.loads(blobs["manifest.json"])[0]
out = pathlib.Path(sys.argv[1])
out.mkdir()
for index, name in enumerate([entry["Config"], *entry["Layers"]]):
    (out / str(index)).write_bytes(blobs[name])
' "$1"
}""",
        "compare /tmp/with",
        """cat > /opt/codebuild/bin/runc <<'EOF'
#!/usr/bin/env python3
import os, sys
os.execv("/usr/local/bin/runc", ["runc", *sys.argv[1:]])
EOF""",
        "compare /tmp/without", "diff -r /tmp/with /tmp/without",
    ]
    build = start(buildspecOverride=yaml.safe_dump(spec(*commands)))
    assert wait(build) == "SUCCEEDED", str(build["phases"]) + output(build)


@pytest.mark.data_plane
@pytest.mark.parametrize("reason", ["STOPPED", "TIMED_OUT", "reset"])
def test_cancel(registry, reason, monkeypatch):
    if reason == "TIMED_OUT":
        monkeypatch.setattr(cb, "_timeout_seconds", lambda project: 18)
    commands = [login(registry), f"docker pull {registry}/base", f"printf 'FROM {registry}/base\nRUN echo running-now && sleep 180\n' > Dockerfile",
                "docker build --progress=plain ."]
    build = start(buildspecOverride=yaml.safe_dump(spec(*commands)))
    wait(build, lambda b: b["buildComplete"] or (
        b["currentPhase"] == "BUILD" and any(line.endswith("running-now") for line in output(b).splitlines())))
    assert not build["buildComplete"], str(build["phases"]) + output(build)
    box = cb._container_for_build(build["id"])
    assert all(m["Type"] == "volume" for m in box.attrs["Mounts"]), box.attrs["Mounts"]
    volumes = {m["Name"] for m in box.attrs["Mounts"]}
    config = box.attrs["HostConfig"]
    assert volumes and not config["Privileged"] and not config["Devices"] and not config["Binds"]
    assert config["CgroupnsMode"] == "private"
    assert {cap.removeprefix("CAP_") for cap in config["CapAdd"]} == {"SYS_ADMIN", "NET_ADMIN"}
    assert 0 < config["NanoCpus"] <= 2 * 10**9 and 0 < config["Memory"] <= 4 << 30
    if reason == "STOPPED":
        cb._stop_build({"id": build["id"]})
    elif reason == "reset":
        cb.reset()
    assert wait(build) == ("STOPPED" if reason == "reset" else reason)
    clean(build)
    assert not volumes.intersection(v.name for v in ecs._docker.volumes.list())


@pytest.mark.data_plane
def test_policy(registry):
    endpoint = next(ep for ep in ec2._vpc_endpoints.values() if ep["ServiceName"].endswith("ecr.dkr"))
    endpoint["PolicyDocument"] = json.dumps(dict(Statement=[dict(Effect="Allow", Principal="*", Resource="*",
        Action=["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"])]))
    commands = [login(registry), f"docker pull {registry}/base", f"docker tag {registry}/base {registry}/result", f"docker push {registry}/result"]
    build = start(buildspecOverride=yaml.safe_dump(spec(*commands)))
    assert wait(build) == "FAILED", str(build["phases"]) + output(build)
    assert "docker push" in str(build["phases"]) and not ecr._images.get("result")


@pytest.mark.data_plane
def test_private_network(registry, launch, request):
    gateway = ecs._docker.containers.run(IMAGE, entrypoint=["python", "-m", "hypercorn"],
        command=["ministack.app:app", "--bind", "0.0.0.0:4566"], detach=True)
    request.addfinalizer(lambda: gateway.remove(force=True, v=True))
    gateway.reload()
    address = gateway.attrs["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]
    deadline = time.monotonic() + 20
    while not reaches(gateway, address, 4566):
        assert time.monotonic() < deadline
    other_vpc = "vpc-peer"
    ec2._vpcs[other_vpc] = dict(ec2._vpcs[ec2._DEFAULT_VPC_ID], VpcId=other_vpc, CidrBlock="10.12.0.0/16")
    ec2._subnets["subnet-peer"] = dict(ec2._subnets["subnet-a"], SubnetId="subnet-peer",
                                      VpcId=other_vpc, CidrBlock="10.12.1.0/24")
    _, peer, _ = launch([group("sg-peer", other_vpc)], subnet_id="subnet-peer")
    host = ecs._docker.networks.get("bridge").attrs["IPAM"]["Config"][0]["Gateway"]
    denied = ["1.1.1.1:443", host + ":4566", "host.docker.internal:4566", address + ":4566",
              peer["PrivateIpAddress"] + ":8080"]
    checks = ('for dst in ' + " ".join(denied) +
              '; do if nc -w1 "${dst%:*}" "${dst##*:}" </dev/null; then exit 1; fi; done')
    tls = f"curl -fsS -u AWS:{PASSWORD} https://{registry}/v2/"
    dockerfile = f"FROM {registry}/base\nRUN {tls} && {checks}\nRUN --network=host {tls} && {checks}"
    build = start(buildspecOverride=yaml.safe_dump(spec(login(registry), tls, checks, f"cat > Dockerfile <<'EOF'\n{dockerfile}\nEOF",
                                                       "docker build --allow network.host --progress=plain .")))
    assert wait(build) == "SUCCEEDED", str(build["phases"]) + output(build)
    ec2_action("RevokeSecurityGroupIngress", GroupId="sg-registry", **permission("sg-build", 443))
    # Changes to the build's own network stack must not affect the bridge policy.
    denied = start(buildspecOverride=yaml.safe_dump(spec(
        "iptables -F", "ip addr add 192.0.2.1/32 dev lo", "ip route add 198.51.100.0/24 dev lo",
        tls + " --connect-timeout 2")))
    assert wait(denied) == "FAILED" and "curl" in str(denied["phases"])


@pytest.mark.data_plane
def test_metadata_filter(registry):
    access = 'curl -fsS "http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" -o /dev/null'
    targets = "169.254.170.2 169.254.169.254"
    drop = f"for ip in {targets}; do iptables -I OUTPUT -d $ip -j DROP && iptables -I FORWARD -d $ip -j DROP; done"
    check = f'for ip in {targets}; do if curl -sS --max-time 2 http://$ip/; then exit 1; fi; done'
    commands = [login(registry), access, drop, check, f"cat > Dockerfile <<'EOF'\nFROM {registry}/base\nRUN {check}\nEOF",
                "docker build --progress=plain .", drop.replace("-I ", "-D "), access]
    build = start(buildspecOverride=yaml.safe_dump(spec(*commands)))
    assert wait(build) == "SUCCEEDED", str(build["phases"]) + output(build)


@pytest.mark.data_plane
def test_distinct_builds(runner):
    runner["concurrentBuildLimit"] = 1
    first = start(buildspecOverride=yaml.safe_dump(spec(
        "docker volume create first", "python3 -m http.server 8080 &", "echo alive", "sleep 90")))
    wait(first, lambda b: b["buildComplete"] or (b["currentPhase"] == "BUILD" and "alive" in output(b)))
    assert cb._start_build(dict(projectName="sample"))[0] == 400
    runner["concurrentBuildLimit"] = 2
    second = start(buildspecOverride=yaml.safe_dump(spec("test -z \"$(docker volume ls -q)\"", "sleep 10")))
    wait(second, lambda b: b["buildComplete"] or b["currentPhase"] == "BUILD")
    a, b = [cb._container_for_build(item["id"]) for item in (first, second)]
    assert a.attrs["HostConfig"]["NetworkMode"] != b.attrs["HostConfig"]["NetworkMode"]
    key = "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"
    uri = a.exec_run(["printenv", key]).output.strip().decode()
    assert uri and uri != b.exec_run(["printenv", key]).output.strip().decode()
    assert b.exec_run(["curl", "-sS", "-o", "/dev/null", "-w", "%{response_code}",
                       "http://169.254.170.2" + uri]).output == b"403"
    ip = ec2._network_interfaces[first["networkInterface"]["networkInterfaceId"]]["PrivateIpAddress"]
    assert reaches(a, "127.0.0.1") and not reaches(b, ip)
    assert wait(second) == "SUCCEEDED"
    cb._stop_build({"id": first["id"]})
    clean(first)


def test_cfn_vpc(project):
    from ministack.services.cloudformation import provisioners as cfn
    props = dict(Name="from-stack", VpcConfig=dict(VpcId=ec2._DEFAULT_VPC_ID, Subnets=["subnet-a"],
                                                  SecurityGroupIds=["sg-build"]), ConcurrentBuildLimit=1)
    cfn._codebuild_project_create("Build", props, "stack")
    assert cb._projects["from-stack"]["vpcConfig"] == project["vpcConfig"]
    assert cb._projects["from-stack"]["concurrentBuildLimit"] == 1
    cfn._codebuild_project_update("from-stack", props, dict(props, VpcConfig={}), "stack")
    assert cb._projects["from-stack"]["vpcConfig"] == {}


def test_curated_image_and_architecture(project, monkeypatch):
    client = Mock()
    client.info.return_value = dict(Architecture="aarch64", NCPU=1, MemTotal=1 << 30)
    monkeypatch.setattr(cb, "_get_docker", lambda: client)
    client.images.get.side_effect = RuntimeError("missing")
    build = start()
    assert wait(build) == "FAULT" and "aws-codebuild-docker-images" in str(build["phases"])
    client.images.get.side_effect = None
    client.images.get.return_value.attrs = dict(Architecture="amd64", Os="linux")
    build = start()
    assert wait(build) == "FAULT" and "linux/arm64" in str(build["phases"])
    client.containers.create.assert_not_called()
    client.images.pull.assert_not_called()


def test_does_not_queue_over_limit(project):
    project["concurrentBuildLimit"] = 1
    cb._builds["sample:running"] = dict(projectName="sample", buildStatus="IN_PROGRESS")
    assert cb._start_build(dict(projectName="sample"))[0] == 400


def test_restart(project):
    build = cb._submitted_view(cb._make_build_record(project, "sample:interrupted"))
    cb._builds[build["id"]] = build
    snapshot = cb.get_state()
    cb.reset()
    cb.load_persisted_state(snapshot)
    restored = cb._builds[build["id"]]
    assert restored["buildComplete"] and restored["buildStatus"] == "FAULT"
    assert "restart" in str(restored["phases"])


def test_explicit_exit(project):
    from ministack.core.codebuild_runner import script
    phases = {"build": {"commands": ["exit 13"], "finally": ["echo cleanup"]}}
    result = subprocess.run(["/bin/sh", "-c", script(phases)], capture_output=True, text=True)
    assert "FAIL commands 0 13" in result.stderr
    assert "cleanup" in result.stdout


def test_scope_and_role_lifetime(project):
    import asyncio

    from ministack.core.vpc_gateway import ExecutionRole, _metadata
    from ministack.services import imds, sts

    role = ExecutionRole(project["serviceRole"], "build")
    task = {"_credentials_id": "one", "build_role": role}
    path = "/v2/credentials/one"
    assert asyncio.run(_metadata(task, "GET", "/v2/credentials/two"))[0] == 403
    reply = json.loads(asyncio.run(_metadata(task, "GET", path))[2])
    assert reply["RoleArn"] == project["serviceRole"]
    assert reply["AccessKeyId"] in sts._sessions
    assert imds.plain_credentials_response(path)[0] == 404
    role.close()
    assert reply["AccessKeyId"] not in sts._sessions
    assert asyncio.run(_metadata(task, "GET", path))[0] == 403


def test_held_image(project, monkeypatch):
    from ministack.core.codebuild_vpc import _image
    client = Mock()
    client.images.get.return_value.attrs = dict(Os="linux", Architecture="arm64")
    monkeypatch.setattr(ecr, "_held_image", lambda name: True)
    loader = Mock(return_value="loaded")
    monkeypatch.setattr(ecr, "load_held_image", loader)
    env = dict(image="local/build")
    _image(client, env, {"Architecture": "aarch64"}, "")
    loader.assert_called_once_with(client, "local/build", "arm64")
    client.images.get.assert_called_once_with("loaded")
    loader.return_value = None
    with pytest.raises(RuntimeError, match="ECR"):
        _image(client, env, {"Architecture": "aarch64"}, "")
    client.images.get.assert_called_once()


@pytest.mark.parametrize("flag,vpc", [("0", True), ("1", False)])
def test_local_agent_unchanged(project, monkeypatch, flag, vpc):
    import threading
    monkeypatch.setenv("MINISTACK_VPC_NETWORK", flag)
    if not vpc:
        project.pop("vpcConfig")
    called = threading.Event()
    monkeypatch.setattr(cb, "_execute_build", lambda *_: called.set())
    start()
    assert called.wait(2)


@pytest.mark.data_plane
def test_boot_cleanup(runner):
    from ministack.core import codebuild_runner, codebuild_vpc, container_reaper

    # Provision without a worker so the boot sweep is the only possible owner.
    build = cb._submitted_view(cb._make_build_record(runner, "sample:orphan"))
    job = codebuild_vpc.Job(runner, build)
    _, variables, phases = codebuild_runner.parse(runner)
    try:
        job._provision(ecs._docker, variables, phases)
        box = job.container
        box.reload()
        volumes = {m["Name"] for m in box.attrs["Mounts"]}
        assert volumes
        eni = build["networkInterface"]["networkInterfaceId"]
        assert eni not in ec2.get_state()["network_interfaces"]
        # The dead process would have no remaining relay thread to restart.
        job.workload.close()
        assert container_reaper.reap_all(ecs._docker, stop_timeout=1) == 1
        clean(build)
        assert not volumes.intersection(v.name for v in ecs._docker.volumes.list())
    finally:
        if job.workload:
            job.workload.close()
