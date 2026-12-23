# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""AWS documentation, not observations from an AWS account.

https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html
https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html
https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html
https://docs.aws.amazon.com/vpc/latest/userguide/subnet-sizing.html
https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-task-networking.html
"""

import asyncio
import json
import os
import time
import uuid
from unittest.mock import Mock

import pytest

from ministack.core import container_reaper
from ministack.core import vpc_network as net
from ministack.core.responses import request_scope
from ministack.services import ec2, ecs


@pytest.fixture(scope="session")
def reset_server():
    """These tests exercise local service records and need no shared server."""


@pytest.fixture
def subnet(monkeypatch):
    monkeypatch.setenv("MINISTACK_VPC_NETWORK", "1")
    with request_scope(str(uuid.uuid4().int)[:12], "us-east-1"):
        ec2._ensure_defaults_initialized()
        ec2._subnets["subnet-a"] = {
            "SubnetId": "subnet-a", "VpcId": ec2._DEFAULT_VPC_ID,
            "CidrBlock": "172.31.100.0/28", "AvailabilityZone": "us-east-1b",
        }
        yield "subnet-a"


def test_allocate_reserved_in_use_secondary_and_exhaustion(subnet):
    ec2._network_interfaces["other"] = {
        "VpcId": ec2._DEFAULT_VPC_ID, "PrivateIpAddress": "172.31.100.4",
        "PrivateIpAddresses": [{"PrivateIpAddress": "172.31.100.6"}],
    }
    enis = [ec2.allocate_task_interface(subnet, [], "task") for _ in range(9)]
    assert [eni["PrivateIpAddress"] for eni in enis] == [
        f"172.31.100.{i}" for i in (5, *range(7, 15))]
    assert enis[0]["Groups"][0]["GroupId"] == ec2._DEFAULT_SG_ID
    assert enis[0]["Status"] == "in-use"
    assert enis[0]["NetworkInterfaceId"] not in ec2.get_state()["network_interfaces"]
    with pytest.raises(ValueError, match="free"):
        ec2.allocate_task_interface(subnet, [], "task")


def test_reject_wrong_vpc(subnet):
    ec2._security_groups["foreign"] = {"VpcId": "vpc-other"}
    with pytest.raises(ValueError):
        ec2.allocate_task_interface(subnet, ["foreign"], "task")


def eni(n, *groups):
    return {
        "NetworkInterfaceId": f"eni-{n:017x}", "MacAddress": f"02:00:00:00:00:{n:02x}",
        "PrivateIpAddress": f"10.0.0.{n}", "Groups": [{"GroupId": g} for g in groups],
        "VpcId": "vpc-a", "OwnerId": "123456789012",
    }


ALL = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}


def compile_pair(ingress, egress=ALL):
    return net.compile_rules("10.0.0.0/16", [eni(4, "empty", "client"), eni(5, "server")], {
        "empty": {}, "client": {"IpPermissionsEgress": [egress]},
        "server": {"IpPermissions": [ingress]},
    }, {"pl-a": {"Entries": [{"Cidr": "10.0.0.0/24"}]}})


def test_bridge_guards_and_stateful_union():
    rules = compile_pair({"IpProtocol": "6", "FromPort": 8000, "ToPort": 8010,
                          "UserIdGroupPairs": [{"GroupId": "client"}]})
    assert "table bridge" in rules
    assert rules.count("policy drop") >= 2
    for field in ("ether saddr", "arp saddr ether", "arp saddr ip", "arp daddr ip 10.0.0.0/16",
                  "ip saddr 10.0.0.4"):
        assert rules.index(field) < rules.index("ct state established,related")
    assert "iifname" in rules and "oifname" in rules
    assert "ip saddr 10.0.0.4 tcp dport 8000-8010 accept" in rules
    assert "ip daddr 0.0.0.0/0 return" in rules
    assert "ip daddr 10.0.0.5" in rules


@pytest.mark.parametrize(("permission", "expr"), [
    ({"IpProtocol": "icmp", "FromPort": 8, "ToPort": 0}, "icmp type 8 icmp code 0"),
    ({"IpProtocol": "1", "FromPort": -1, "ToPort": -1}, "ip protocol 1"),
    ({"IpProtocol": "udp", "FromPort": 53, "ToPort": 53}, "udp dport 53"),
    ({"IpProtocol": "47"}, "ip protocol 47"),
])
def test_protocols_and_prefix_lists(permission, expr):
    rules = compile_pair({**permission, "PrefixListIds": [{"PrefixListId": "pl-a"}]})
    assert f"ip saddr 10.0.0.0/24 {expr} accept" in rules


@pytest.mark.parametrize("bad", [
    {"IpProtocol": "tcp"}, {"IpProtocol": "17", "FromPort": -1, "ToPort": 53},
    {"IpProtocol": "udp", "FromPort": 100, "ToPort": 2}, {"IpProtocol": "999"},
    {"IpProtocol": "icmp", "FromPort": -1, "ToPort": 1}, {"IpProtocol": "unknown"},
    {"IpRanges": [{"CidrIp": "garbage"}]}, {"IpProtocol": "tcp accept"},
    {"IpRanges": [{"CidrIp": "0.0.0.0/0.0.0.0"}]}, {"IpProtocol": "-01"},
])
def test_invalid_never_widens_rule(bad, caplog):
    rules = compile_pair({**ALL, **bad})
    assert "ip saddr 0.0.0.0/0" not in rules
    assert "Ignoring" in caplog.text


@pytest.mark.parametrize("extra, container, reason", [
    ({}, {"privileged": True}, "privileged container one"),
    ({"volumes": [{"name": "sock", "host": {"sourcePath": "/var/run/docker.sock"}}]}, {}, "host volume sock"),
    # Both spellings at once: the check must read the one the container is built from.
    ({"volumes": [{"name": "sock", "host": {"sourcePath": ""}, "Host": {"SourcePath": "/"}}]}, {}, "host volume sock"),
    ({}, {"linuxParameters": {"capabilities": {"add": ["SYS_PTRACE"]}, "Capabilities": {"Add": ["SYS_ADMIN"]}}},
     "Linux capabilities SYS_ADMIN"),
    ({"pidMode": "host"}, {}, "pidMode host"),
    ({"ipcMode": "host"}, {}, "ipcMode host"),
    ({}, {"linuxParameters": {"capabilities": {"add": ["SYS_PTRACE", "NET_ADMIN"]}}}, "Linux capabilities NET_ADMIN"),
    ({}, {"linuxParameters": {"capabilities": {"add": ["ALL"]}}}, "Linux capabilities ALL"),
    ({}, {"linuxParameters": {"devices": [{"hostPath": "/dev/kmsg"}]}}, "host devices in container one"),
])
def test_host_access_is_refused_before_docker_is_used(subnet, monkeypatch, extra, container, reason):
    from unittest.mock import MagicMock

    client = MagicMock()
    monkeypatch.setattr(ecs, "_get_docker", lambda: client)
    ecs._register_task_definition({"family": "escape", "networkMode": "awsvpc", **extra,
                                   "containerDefinitions": [{"name": "one", "image": "unused", **container}]})
    task = json.loads(ecs._run_task({"taskDefinition": "escape"})[2])["tasks"][0]
    assert task["lastStatus"] == "STOPPED"
    assert task["stoppedReason"] == f"ResourceInitializationError: VPC networking does not allow {reason}"
    client.containers.run.assert_not_called()
    client.containers.create.assert_not_called()


@pytest.mark.parametrize("extra", [
    {"volumes": [{"name": "scratch"}, {"name": "empty", "host": {}}], "pidMode": "task"},
    {"containerDefinitions": [{"name": "one", "linuxParameters": {
        "capabilities": {"add": ["SYS_PTRACE"], "drop": ["ALL"]}}}]},
])
def test_what_fargate_allows_is_not_refused(extra):
    assert ecs._host_access({"containerDefinitions": [{"name": "one"}], **extra}) is None


def test_no_docker_does_not_simulate_success(subnet, monkeypatch):
    monkeypatch.setattr(ecs, "_get_docker", lambda: None)
    ecs._register_task_definition({"family": "isolated", "networkMode": "awsvpc",
                                   "containerDefinitions": [{"name": "one", "image": "unused"}]})
    task = json.loads(ecs._run_task({"taskDefinition": "isolated"})[2])["tasks"][0]
    assert task["lastStatus"] == "STOPPED"
    assert task["stoppedReason"].startswith("ResourceInitializationError:")


def test_reload_failure_blocks_traffic(subnet, monkeypatch):
    router = Mock()
    load = Mock(side_effect=[RuntimeError("nft failed"), None])
    monkeypatch.setattr(net, "_load", load)
    vpc = net.Network(router, "172.31.0.0/16")
    vpc.reload()
    assert load.call_args.args == (router, net.DROP_ALL)


def test_failed_conntrack_delete_reserves_ip_until_network_closes(subnet, monkeypatch, caplog):
    router = Mock()
    monkeypatch.setattr(net, "_create", lambda client, cidr: net.Network(router, cidr))
    monkeypatch.setattr(net, "_load", Mock())
    monkeypatch.setattr(net, "_connect", Mock())
    monkeypatch.setattr(net, "_networks", {})

    def attach():
        return net.attach(Mock(), Mock(), subnet, [], "ECS task", "interface", {})

    peer, old = attach(), attach()
    ip = old["PrivateIpAddress"]
    empty = (1, b"conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.\n")
    router.exec_run.side_effect = [empty, (1, b"Operation failed: Permission denied")]
    net.detach(old["NetworkInterfaceId"])
    assert [call.args[0] for call in router.exec_run.call_args_list] == [
        ["conntrack", "-D", "--orig-src", ip], ["conntrack", "-D", "--orig-dst", ip],
    ]
    assert old["NetworkInterfaceId"] not in ec2._network_interfaces
    assert any(r.levelname == "ERROR" and ip in r.message for r in caplog.records)
    assert peer["NetworkInterfaceId"] in ec2._network_interfaces
    other = attach()
    assert other["PrivateIpAddress"] != ip

    router.exec_run.side_effect = [empty, empty]
    net.detach(other["NetworkInterfaceId"])
    assert net.reserved_ips(old["VpcId"]) == {ip}
    net.detach(peer["NetworkInterfaceId"])
    assert not net._networks
    assert ec2.allocate_task_interface(subnet, [], "first")["PrivateIpAddress"] == peer["PrivateIpAddress"]
    assert ec2.allocate_task_interface(subnet, [], "second")["PrivateIpAddress"] == ip


def ec2_action(action, **params):
    status, _, body = asyncio.run(ec2.handle_request("POST", "/", {}, b"", {"Action": action, **params}))
    assert status == 200, body
    return body


# The test image is the local MiniStack build. Run ECS in process to exercise
# the worker, including its rollback path, without changing the gateway's mode.
IMAGE = os.environ.get("MINISTACK_TEST_IMAGE", "ministack:vpc-test")
LISTEN = """
import signal, socket, threading
signal.signal(signal.SIGTERM, lambda *_: exit(0))
def echo(client):
    with client:
        while data := client.recv(20):
            client.sendall(data)
def serve(sock):
    while True:
        threading.Thread(target=echo, args=(sock.accept()[0],), daemon=True).start()
for port in (8080, 8081):
    threading.Thread(target=serve, args=(socket.create_server(('', port)),), daemon=True).start()
signal.pause()
"""
PROBE = """
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 1)
except OSError:
    sys.exit(10)
"""


def wait_for_file(container, name):
    deadline = time.monotonic() + 5
    while container.exec_run(["sh", "-c", 'test -f "$1"', "sh", "/tmp/" + name]).exit_code:
        assert time.monotonic() < deadline, name
        time.sleep(.05)


def reaches(container, address, port=8080):
    code, output = container.exec_run(["python", "-c", PROBE, address, str(port)])
    assert code in (0, 10), output
    return code == 0


@pytest.fixture
def launch(subnet, monkeypatch):
    import docker

    try:
        client = docker.from_env(timeout=20)
        client.ping()
    except docker.errors.DockerException as exc:
        if "Permission denied" in str(exc):
            raise
        pytest.skip(f"Docker unavailable: {exc}")
    monkeypatch.setenv("MINISTACK_HOSTNAME", "test-vpc-" + uuid.uuid4().hex)
    image = client.images.get(IMAGE)
    monkeypatch.setattr(net, "_own_image", lambda client: image.id)
    monkeypatch.setattr(ecs, "_docker", client)
    tasks = []

    def start(groups, *, subnet_id=subnet, failure=False, sidecar=False, role=None, client_image=None):
        family = "isolated-" + uuid.uuid4().hex[:8]
        containers = [{"image": IMAGE, "entryPoint": ["python"],
                       "command": ["-c", LISTEN], "name": "web",
                       "stopTimeout": 2}]
        if client_image:
            try:
                client.images.get(client_image)
            except docker.errors.ImageNotFound:
                pytest.skip(f"{client_image} is not installed")
            containers[0].update(image=client_image, entryPoint=["sleep"], command=["300"])
        if sidecar:
            containers.append({"image": IMAGE, "name": "sidecar", "entryPoint": ["sleep"],
                               "command": ["300"], "stopTimeout": 2})
        ecs._register_task_definition({
            "family": family, "networkMode": "awsvpc", "containerDefinitions": containers, "taskRoleArn": role,
        })
        result = ecs._run_task({"taskDefinition": family, "networkConfiguration": {
            "awsvpcConfiguration": {"subnets": [subnet_id], "securityGroups": groups}}})
        arn = json.loads(result[2])["tasks"][0]["taskArn"]
        tasks.append(arn)
        task = ecs._tasks[arn]
        deadline = time.monotonic() + 45
        while task["lastStatus"] not in ("RUNNING", "STOPPED") or (
                failure and (task.get("_pause_id") or ec2._network_interfaces)):
            assert time.monotonic() < deadline, task
            time.sleep(.05)
        if failure:
            assert task["lastStatus"] == "STOPPED"
            assert task["stoppedReason"].startswith("ResourceInitializationError:")
            return task
        assert task["lastStatus"] == "RUNNING", task["stoppedReason"]
        details = {item["name"]: item["value"] for item in task["attachments"][0]["details"]}
        assert set(details) == {"subnetId", "networkInterfaceId", "macAddress",
                                "privateDnsName", "privateIPv4Address"}
        eni = ec2._network_interfaces[details["networkInterfaceId"]]
        assert eni["PrivateIpAddress"] == details["privateIPv4Address"]
        box = client.containers.get(task["_docker_ids"][0])
        assert box.attrs["HostConfig"]["NetworkMode"] == "container:" + task["_pause_id"]
        assert not box.attrs["HostConfig"]["CapAdd"]
        while not client_image and not reaches(box, "127.0.0.1", 8081):
            assert time.monotonic() < deadline
        if sidecar:
            assert reaches(client.containers.get(task["_docker_ids"][1]), "127.0.0.1", 8080)
        return box, eni, arn

    try:
        yield start
    finally:
        for arn in tasks:
            ecs._stop_task({"task": arn})
        # Reclaim Created containers even when Docker timed out before returning an id.
        container_reaper.reap_all(client, stop_timeout=1)
        client.close()


def group(name, vpc=None, egress=True):
    ec2._security_groups[name] = {
        "GroupId": name, "GroupName": name, "VpcId": vpc or ec2._DEFAULT_VPC_ID,
        "IpPermissions": [], "IpPermissionsEgress": [dict(ALL, UserIdGroupPairs=[], Ipv6Ranges=[], PrefixListIds=[])] if egress else [],
    }
    return name


def permission(source, port=8080):
    return {"IpPermissions.1.IpProtocol": "tcp", "IpPermissions.1.FromPort": str(port),
            "IpPermissions.1.ToPort": str(port), "IpPermissions.1.Groups.1.GroupId": source}


@pytest.mark.data_plane
def test_udp_connection_does_not_follow_reused_address(launch):
    client, server, closed = group("sg-client"), group("sg-server"), group("sg-closed")
    allow = permission(client)
    allow["IpPermissions.1.IpProtocol"] = "udp"
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=server, **allow)
    sender, _, _ = launch([client])

    def listen(sg):
        box, interface, arn = launch([sg])
        box.exec_run(["python", "-c", """
import pathlib, socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('', 8080))
    pathlib.Path('/tmp/ready').touch()
    while True:
        data, peer = sock.recvfrom(64)
        pathlib.Path('/tmp/received').touch()
        sock.sendto(data, peer)
"""], detach=True)
        wait_for_file(box, "ready")
        return box, interface["PrivateIpAddress"], arn

    _, ip, arn = listen(server)
    sender.exec_run(["python", "-c", """
import pathlib, socket, sys, time
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('', 40000))
    sock.connect((sys.argv[1], 8080))
    sock.settimeout(2)
    sock.send(b'open')
    assert sock.recv(64) == b'open'
    pathlib.Path('/tmp/opened').touch()
    while not pathlib.Path('/tmp/retry').exists():
        time.sleep(.05)
    for _ in range(10):
        sock.send(b'retry')
        time.sleep(.05)
    pathlib.Path('/tmp/sent').touch()
    while not pathlib.Path('/tmp/allowed').exists():
        time.sleep(.05)
    sock.send(b'allowed')
    assert sock.recv(64) == b'allowed'
    pathlib.Path('/tmp/confirmed').touch()
""", ip], detach=True)
    wait_for_file(sender, "opened")
    ecs._stop_task({"task": arn})
    replacement, reused, _ = listen(closed)
    assert reused == ip
    sender.exec_run(["touch", "/tmp/retry"])
    wait_for_file(sender, "sent")
    assert replacement.exec_run(["test", "!", "-e", "/tmp/received"]).exit_code == 0
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=closed, **allow)
    sender.exec_run(["touch", "/tmp/allowed"])
    wait_for_file(sender, "confirmed")


@pytest.mark.data_plane
def test_live_traffic_and_release(launch):
    client, server = group("sg-client"), group("sg-server")
    a, first, arn = launch([client])
    b, second, _ = launch([server], sidecar=True)
    ip = second["PrivateIpAddress"]
    allow = dict(GroupId=server, **permission(client))
    assert not reaches(a, ip)
    ec2_action("AuthorizeSecurityGroupIngress", **allow)
    assert reaches(a, ip)
    assert not reaches(a, ip, 8081)
    assert not reaches(b, first["PrivateIpAddress"])
    assert not reaches(a, "1.1.1.1", 443)
    assert not reaches(a, "172.31.100.1", 4566)
    # Run a real gateway off the VPC, with no daemon socket or published ports.
    gateway = ecs._docker.containers.run(
        IMAGE, entrypoint=["python", "-m", "hypercorn"], detach=True,
        command=["ministack.app:app", "--bind", "0.0.0.0:4566"],
    )
    try:
        gateway.reload()
        address = gateway.attrs["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]
        deadline = time.monotonic() + 20
        while not reaches(gateway, address, 4566):
            assert time.monotonic() < deadline, gateway.logs(tail=10)
            time.sleep(.2)
        assert not reaches(a, address, 4566)
    finally:
        gateway.remove(force=True, v=True)
    assert not reaches(a, "fe80::1%eth0")
    assert a.exec_run(["cat", "/proc/sys/net/ipv6/conf/eth0/disable_ipv6"]).output.strip() == b"1"
    assert a.exec_run(["nft", "flush", "ruleset"]).exit_code != 0
    assert reaches(a, ip)
    assert not reaches(a, ip, 8081)
    a.exec_run(["python", "-c", """
import pathlib, socket, sys, time
with socket.create_connection((sys.argv[1], 8080), 3) as sock:
    for stage in ("opened", "survived"):
        sock.sendall(b'x')
        assert sock.recv(1) == b'x'
        pathlib.Path('/tmp/' + stage).touch()
        while not pathlib.Path('/tmp/revoked').exists():
            time.sleep(.05)
""", ip], detach=True)
    wait_for_file(a, "opened")
    ec2_action("RevokeSecurityGroupIngress", **allow)
    assert not reaches(a, ip)
    a.exec_run(["touch", "/tmp/revoked"])
    wait_for_file(a, "survived")
    ec2_action("AuthorizeSecurityGroupIngress", **allow)
    assert reaches(a, ip)
    for sg in (server, group("sg-closed", egress=False)):
        ec2_action("ModifyNetworkInterfaceAttribute", NetworkInterfaceId=first["NetworkInterfaceId"],
                   **{"SecurityGroupId.1": sg})
        assert not reaches(a, ip)
    ec2_action("ModifyNetworkInterfaceAttribute", NetworkInterfaceId=first["NetworkInterfaceId"],
               **{"SecurityGroupId.1": client})
    assert reaches(a, ip)
    ec2_action("RevokeSecurityGroupEgress", GroupId=client, **{
        "IpPermissions.1.IpProtocol": "-1", "IpPermissions.1.IpRanges.1.CidrIp": "0.0.0.0/0"})
    assert not reaches(a, ip)
    ecs._stop_task({"task": arn})
    assert first["NetworkInterfaceId"] not in ec2._network_interfaces
    assert launch([client])[1]["PrivateIpAddress"] == first["PrivateIpAddress"]


@pytest.mark.data_plane
def test_bridge_address_survives_other_workloads(launch):
    """The others' neighbor entries for the resolver and endpoints point at it."""
    sg = group("sg-bridge")
    launch([sg])
    network, = net._networks.values()

    def address():
        return network.router.exec_run(["cat", "/sys/class/net/br0/address"]).output.strip().decode()

    seen = {address()}
    for _ in range(3):
        _, _, arn = launch([sg])
        seen.add(address())
        ecs._stop_task({"task": arn})
        seen.add(address())
    assert seen == {"02:01:00:00:00:01"}


@pytest.mark.data_plane
def test_duplicate_cidr_and_source_identity(launch, subnet):
    sg = group("sg-first")
    a, source, _ = launch([sg])
    _, target, _ = launch([sg])
    ip = target["PrivateIpAddress"]
    assert not reaches(a, ip)
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=sg, **permission(sg))
    assert reaches(a, ip)
    # Give the filter a mismatched binding, one field at a time. Real traffic
    # must stop even with a CIDR rule that accepts every source.
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=sg, **{
        "IpPermissions.1.IpProtocol": "-1", "IpPermissions.1.IpRanges.1.CidrIp": "0.0.0.0/0"})
    for field, mismatch in (("MacAddress", "02:12:34:56:78:99"), ("PrivateIpAddress", "172.31.100.9")):
        original = source[field]
        source[field] = mismatch
        net.refresh()
        assert not reaches(a, ip)
        source[field] = original
        net.refresh()
        assert reaches(a, ip)
    ec2._vpcs["vpc-b"] = dict(ec2._vpcs[ec2._DEFAULT_VPC_ID], VpcId="vpc-b")
    ec2._subnets["subnet-b"] = dict(ec2._subnets[subnet], VpcId="vpc-b", SubnetId="subnet-b")
    other = group("sg-second", "vpc-b")
    c, _, _ = launch([other], subnet_id="subnet-b")
    assert launch([other], subnet_id="subnet-b")[1]["PrivateIpAddress"] == ip
    # Both destinations exist at once. Opposite port policies must be independent.
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=other, **permission(other, 8081))
    assert reaches(c, ip, 8081)
    assert not reaches(c, ip)
    assert reaches(a, ip)
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=other, **permission(other))
    assert reaches(c, ip)


@pytest.mark.data_plane
def test_failed_attach_never_launches_workload(launch, monkeypatch):
    run = Mock(side_effect=AssertionError("workload launched"))
    monkeypatch.setattr(ecs, "_run_docker_container", run)
    monkeypatch.setattr(net, "_connect", Mock(side_effect=RuntimeError("link failed")))
    task = launch([], failure=True)
    assert "link failed" in task["stoppedReason"]
    assert not ec2._network_interfaces
    run.assert_not_called()


def test_mutations_refresh_only_the_current_tenant(subnet, monkeypatch):
    from ministack.core.responses import get_account_id, get_region
    from ministack.services.cloudformation import provisioners as cfn

    owner = get_account_id()
    sg = group("sg-live")
    interface = ec2.allocate_task_interface(subnet, [sg], "one")
    router = Mock()
    network = net.Network(router, "172.31.0.0/16")
    network.interfaces[interface["NetworkInterfaceId"]] = interface
    monkeypatch.setitem(net._networks, (owner, get_region(), ec2._DEFAULT_VPC_ID), network)
    foreign = Mock()
    monkeypatch.setitem(net._networks, (owner, "us-west-2", ec2._DEFAULT_VPC_ID), foreign)
    load = Mock()
    monkeypatch.setattr(net, "_load", load)

    props = {"GroupId": sg, "IpProtocol": "tcp", "FromPort": 9000, "ToPort": 9000,
             "CidrIp": "172.31.0.0/16"}
    rule, _ = cfn._ec2_sg_ingress_create("Web", props, "stack")
    assert "tcp dport 9000 accept" in load.call_args.args[1]
    cfn._ec2_sg_ingress_delete(rule, props)
    assert "tcp dport 9000 accept" not in load.call_args.args[1]

    ec2_action("CreateManagedPrefixList", PrefixListName="local", MaxEntries="2",
               AddressFamily="IPv4", **{"Entry.1.Cidr": "172.31.0.0/16"})
    prefix = next(iter(ec2._prefix_lists))
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=sg, **{
        "IpPermissions.1.IpProtocol": "tcp", "IpPermissions.1.FromPort": "80",
        "IpPermissions.1.ToPort": "80", "IpPermissions.1.PrefixListIds.1.PrefixListId": prefix,
    })
    assert "ip saddr 172.31.0.0/16 tcp dport 80 accept" in load.call_args.args[1]
    rule = ec2._security_groups[sg]["IpPermissions"][0]["SecurityGroupRuleId"]
    ec2_action("ModifySecurityGroupRules", GroupId=sg, **{
        "SecurityGroupRule.1.SecurityGroupRuleId": rule,
        "SecurityGroupRule.1.SecurityGroupRule.FromPort": "443",
        "SecurityGroupRule.1.SecurityGroupRule.ToPort": "443",
    })
    assert "tcp dport 443 accept" in load.call_args.args[1]
    ec2_action("ModifyManagedPrefixList", PrefixListId=prefix,
               **{"RemoveEntry.1.Cidr": "172.31.0.0/16"})
    assert "tcp dport 443 accept" not in load.call_args.args[1]
    foreign.reload.assert_not_called()


def test_rules_are_installed_before_connect(subnet, monkeypatch):
    holder, client = Mock(), Mock()
    calls = Mock()
    monkeypatch.setattr(net, "_create", lambda client, cidr: net.Network(Mock(), cidr))
    monkeypatch.setattr(net, "_load", calls.load)
    monkeypatch.setattr(net, "_connect", calls.connect)
    task = {"_subnet": subnet, "_vpc_groups": [], "taskArn": "example"}
    eni = net.attach(client, holder, subnet, [], "ECS task", "interface", task)
    try:
        assert [call[0] for call in calls.mock_calls] == ["load", "connect"]
        assert net._port(eni) in calls.load.call_args.args[1]
    finally:
        net.detach(eni["NetworkInterfaceId"])


@pytest.mark.data_plane
def test_cross_subnet_and_failed_reload(launch, monkeypatch):
    sg = group("sg-cross")
    a, _, _ = launch([sg])
    _, target, _ = launch([sg], subnet_id=ec2._DEFAULT_SUBNET_ID_B)
    ip = target["PrivateIpAddress"]
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=sg, **permission(sg))
    assert reaches(a, ip)
    load = net._load

    def fail_update(router, rules):
        if rules != net.DROP_ALL:
            raise RuntimeError("simulated failed update")
        load(router, rules)

    with monkeypatch.context() as patch:
        patch.setattr(net, "_load", fail_update)
        ec2_action("AuthorizeSecurityGroupIngress", GroupId=sg, **permission(sg, 8081))
        assert not reaches(a, ip)
    ec2_action("RevokeSecurityGroupIngress", GroupId=sg, **permission(sg, 8081))
    assert reaches(a, ip)


@pytest.mark.data_plane
def test_boot_sweep_removes_orphan_namespace(launch):
    # The fixture supplies a unique instance label. No task owns this namespace.
    client = ecs._docker
    network = net._create(client, "10.0.0.0/16")
    router = network.router
    try:
        assert router.labels[container_reaper.INSTANCE_LABEL] == container_reaper.instance_id()
        assert router.labels[container_reaper.BOOT_LABEL]
        assert container_reaper.reap_all(client, stop_timeout=1) == 1
        assert not client.containers.list(all=True, filters={"id": router.id})
    finally:
        if client.containers.list(all=True, filters={"id": router.id}):
            network.close()


def run_python(box, code, *args):
    result = box.exec_run(["python", "-c", code, *args])
    assert result.exit_code == 0, result.output
    return result.output.strip()


@pytest.mark.data_plane
def test_private_services(launch, subnet):
    from ministack.services import route53resolver as fw
    client, server = group("sg-client"), group("sg-service")
    vpc = ec2._DEFAULT_VPC_ID

    def create(service, **opts):
        ec2_action("CreateVpcEndpoint", VpcId=vpc, ServiceName="com.amazonaws.us-east-1." + service,
                   VpcEndpointType="Interface", PrivateDnsEnabled=opts.pop("PrivateDnsEnabled", "true"),
                   **{"SubnetId.1": subnet, "SecurityGroupId.1": server, **opts})
        return next(e for e in ec2._vpc_endpoints.values() if e["ServiceName"].endswith("." + service))

    logs = create("logs")
    box, eni, _ = launch([client])
    ip = ec2._network_interfaces[logs["NetworkInterfaceIds"][0]]["PrivateIpAddress"]
    assert not reaches(box, ip, 443)
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=server, **permission(client, 443))
    assert reaches(box, ip, 443)
    sdk = """
import boto3, os, socket, sys, urllib.request
from botocore.config import Config
assert 'AWS_ENDPOINT_URL' not in os.environ
assert 'nameserver 172.31.0.2' in open('/etc/resolv.conf').read()
uri = os.environ['ECS_CONTAINER_METADATA_URI_V4']
assert uri.startswith('http://169.254.170.2/v4/')
assert urllib.request.urlopen(uri + '/task', timeout=5).status == 200
client = boto3.client(sys.argv[1], region_name='us-east-1', aws_access_key_id='test',
    aws_secret_access_key='test', config=Config(connect_timeout=3, read_timeout=5, retries={'max_attempts':0}))
assert getattr(client, sys.argv[2])()['ResponseMetadata']['HTTPStatusCode'] == 200
"""
    run_python(box, sdk, "logs", "describe_log_groups")
    create("ecr.api", PrivateDnsEnabled="false")
    lookup = """import socket,sys
try: print(socket.gethostbyname(sys.argv[1]))
except socket.gaierror: print('absent')"""
    assert run_python(box, lookup, "www.example.org") == b"absent"
    assert run_python(box, lookup, "api.ecr.us-east-1.amazonaws.com") == b"absent"
    ecr = next(e for e in ec2._vpc_endpoints.values() if e["ServiceName"].endswith(".ecr.api"))
    ec2_action("ModifyVpcEndpoint", VpcEndpointId=ecr["VpcEndpointId"], PrivateDnsEnabled="true")
    run_python(box, sdk, "ecr", "describe_repositories")
    run_python(box, """
import http.client,ssl,os
c = http.client.HTTPSConnection('logs.us-east-1.amazonaws.com', timeout=4,
    context=ssl.create_default_context(cafile=os.environ['AWS_CA_BUNDLE']))
for path, host, target, status in [
    ('/', 'logs.us-east-1.amazonaws.com','Logs_20140328.DescribeLogGroups',200),
    ('/', 's3.amazonaws.com','',403),
    ('/_ministack/health','logs.us-east-1.amazonaws.com','',403),
    ('/', 'logs.us-east-1.amazonaws.com','AmazonEC2ContainerRegistry_V20150921.DescribeRepositories',403)]:
    c.request('POST',path,b'{}',{'Host':host,'X-Amz-Target':target,'Content-Type':'application/x-amz-json-1.1'})
    r=c.getresponse()
    assert r.status==status,(r.status,r.read())
    r.read()
""")
    fw._associations["assoc"] = dict(VpcId=vpc, Priority=100, FirewallRuleGroupId="g")
    fw._domains["domains"] = ["logs.us-east-1.amazonaws.com."]
    for mode in ("NXDOMAIN", "NODATA", "OVERRIDE"):
        fw._rules["g"] = [dict(Priority=10, Action="BLOCK", FirewallDomainListId="domains",
                               BlockResponse=mode, BlockOverrideDomain="alias.test", BlockOverrideTtl=1)]
        assert run_python(box, lookup, "logs.us-east-1.amazonaws.com") == b"absent"
        assert run_python(box, lookup, eni["PrivateDnsName"]) == eni["PrivateIpAddress"].encode()
    fw._associations.clear()
    ec2_action("CreateVpcEndpoint", VpcId=vpc, ServiceName="com.amazonaws.us-east-1.s3")
    s3 = next(e for e in ec2._vpc_endpoints.values() if e["ServiceName"].endswith(".s3"))
    addr = run_python(box, lookup, "s3.amazonaws.com").decode()
    assert addr != "absent" and not reaches(box, addr, 443)
    ec2_action("ModifyVpcEndpoint", VpcEndpointId=s3["VpcEndpointId"],
               **{"AddRouteTableId.1": ec2._DEFAULT_RTB_ID})
    ec2._security_groups[client]["IpPermissionsEgress"] = []
    net.refresh()
    assert not reaches(box, addr, 443)
    prefix = ec2._resolve_aws_pl("com.amazonaws.us-east-1.s3")
    ec2_action("AuthorizeSecurityGroupEgress", GroupId=client, **{
        "IpPermissions.1.IpProtocol": "tcp", "IpPermissions.1.FromPort": "443",
        "IpPermissions.1.ToPort": "443", "IpPermissions.1.PrefixListIds.1.PrefixListId": prefix["PrefixListId"]})
    run_python(box, sdk + """
import urllib.request
bucket = 'private-test-bucket'
client.create_bucket(Bucket=bucket)
client.put_object(Bucket=bucket, Key='sample', Body=b'private')
url = client.generate_presigned_url('get_object', Params=dict(Bucket=bucket,Key='sample'))
assert urllib.request.urlopen(url,timeout=5).read() == b'private'
""", "s3", "list_buckets")
    ec2_action("AuthorizeSecurityGroupEgress", GroupId=client, **permission(server, 443))
    assert reaches(box, ip, 443)
    create("codeartifact.api", PolicyDocument=json.dumps({"Statement": [{
        "Effect": "Allow", "Principal": "*", "Resource": "*",
        "Action": ["codeartifact:GetRepositoryEndpoint", "codeartifact:GetAuthorizationToken",
                   "sts:GetServiceBearerToken"]}]}))
    create("codeartifact.repositories", PolicyDocument=json.dumps({"Statement": [{
        "Effect": "Allow", "Principal": "*", "Resource": "*", "Action": "codeartifact:ReadFromRepository"}]}))
    from ministack.services import codeartifact
    codeartifact.create_domain("demo")
    codeartifact.create_repository("demo", "tools")
    run_python(box, """
import base64, boto3, os, urllib.request, ssl
client = boto3.client("codeartifact", region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
token = client.get_authorization_token(domain="demo")["authorizationToken"]
url = client.get_repository_endpoint(domain="demo", repository="tools", format="pypi")["repositoryEndpoint"]
assert url.endswith(".d.codeartifact.us-east-1.amazonaws.com/pypi/tools/")
req = urllib.request.Request(url + "simple/", headers={"Authorization": "Basic " +
    base64.b64encode(("aws:" + token).encode()).decode()})
ctx = ssl.create_default_context(cafile=os.environ["AWS_CA_BUNDLE"])
try:
    urllib.request.urlopen(req, context=ctx, timeout=5)
except urllib.error.HTTPError as exc:
    assert exc.code == 404
else:
    raise AssertionError("project listing is unsupported")
""")
    create("execute-api")
    from ministack.services import apigateway_v1 as api
    api_id = json.loads(api._create_rest_api({"name": "private"})[2])["id"]
    root = next(iter(api._resources[api_id]))
    api._put_method(api_id, root, "GET", {"authorizationType": "NONE"})
    api._put_integration(api_id, root, "GET", {"type": "MOCK"})
    api._create_deployment(api_id, {"stageName": "prod"})
    run_python(box, """
import urllib.request,sys
url='https://' + sys.argv[1] + '.execute-api.us-east-1.amazonaws.com/prod/'
assert urllib.request.urlopen(url,timeout=5).read() == b'{}'
""", api_id)
    create("ecr.dkr")
    from ministack.services import ecr
    ecr._create_repository({"repositoryName": "private"})
    digest = ecr._content_digest(b"layer")
    ecr._layer_blobs["private"] = {digest: b"layer"}
    run_python(box, sdk + """
url = client.get_download_url_for_layer(repositoryName="private", layerDigest=sys.argv[3])["downloadUrl"]
assert urllib.request.urlopen(url,timeout=5).read() == b'layer'
""", "ecr", "describe_repositories", digest)
    ec2_action("DeleteVpcEndpoints", **{"VpcEndpointId.1": logs["VpcEndpointId"]})
    assert not reaches(box, ip, 443)
    assert run_python(box, lookup, "logs.us-east-1.amazonaws.com") == b"absent"
    assert run_python(box, lookup, "api.ecr.us-east-1.amazonaws.com") != b"absent"
    # Lose the exec transport without closing the namespace. The same task
    # must be able to use DNS and HTTPS again on a replacement relay.
    import socket
    network = next(n for n in net._networks.values() if eni["NetworkInterfaceId"] in n.interfaces)
    old = network.relay
    old.sock.shutdown(socket.SHUT_RDWR)
    deadline = time.monotonic() + 15
    while network.relay is old:
        assert time.monotonic() < deadline
        time.sleep(.05)
    run_python(box, sdk, "ecr", "describe_repositories")
    # Intentional shutdown does not restart the listener.
    network.relay.close()
    run_python(box, """
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.5)
import struct
name = b'api.ecr.us-east-1.amazonaws.com'
packet = struct.pack('!6H',1,256,1,0,0,0) + b''.join(bytes([len(x)])+x for x in name.split(b'.')) + bytes([0,0,1,0,1])
s.sendto(packet,('172.31.0.2',53))
try:
    s.recvfrom(512)
except OSError:
    pass
else:
    raise AssertionError('unexpected DNS response after relay exit')
""")


@pytest.mark.data_plane
def test_image_pull_from_an_isolated_task_never_reaches_the_internet(launch, subnet, monkeypatch):
    from ministack.core.responses import get_account_id
    from ministack.services import ecr
    client, server = group("sg-client"), group("sg-service")
    ec2_action("CreateVpcEndpoint", VpcId=ec2._DEFAULT_VPC_ID, ServiceName="com.amazonaws.us-east-1.ecr.dkr",
               VpcEndpointType="Interface", PrivateDnsEnabled="true",
               **{"SubnetId.1": subnet, "SecurityGroupId.1": server})
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=server, **permission(client, 443))
    assert ecr._create_pull_through_cache_rule(
        {"ecrRepositoryPrefix": "hub", "upstreamRegistryUrl": "public.ecr.aws"})[0] == 200
    held = b'{"schemaVersion": 2}'
    ecr._create_repository({"repositoryName": "hub/held"})
    ecr._manifest_blobs["hub/held"] = {ecr._content_digest(held): held}
    ecr._endpoint_tokens["ptc"] = get_account_id(), time.time() + 300
    pulled = []
    monkeypatch.setattr(ecr, "_ptc_docker", lambda: object())
    monkeypatch.setattr(ecr, "_ptc_daemon_image", lambda _, ref: pulled.append(ref))
    box, _, _ = launch([client])
    fetch = """
import sys, urllib.error, urllib.request
host = sys.argv[1] + '.dkr.ecr.us-east-1.amazonaws.com'
request = urllib.request.Request(f'https://{host}/v2/{sys.argv[2]}', headers={'Authorization': 'Basic ptc'})
try: print(urllib.request.urlopen(request, timeout=5).status)
except urllib.error.HTTPError as error: print(error.code)
"""
    assert run_python(box, fetch, get_account_id(), "hub/held/manifests/" + ecr._content_digest(held)) == b"200"
    assert run_python(box, fetch, get_account_id(), "hub/evil/image/manifests/secret-in-a-tag") == b"404"
    assert pulled == []


@pytest.mark.data_plane
def test_task_only_paths_and_resolver(launch, subnet):
    from ministack.core.responses import get_account_id

    sg = group("sg-none", egress=False)
    role = f"arn:aws:iam::{get_account_id()}:role/example"
    a, first, _ = launch([sg], role=role)
    b, _, other = launch([sg], role=role)
    task = ecs._tasks[other]
    run_python(a, """
import http.client, os, sys
conn = http.client.HTTPConnection("169.254.170.2",timeout=3)
for path, status in [
    (os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"], 200),
    (sys.argv[1],403), (sys.argv[2],403), ("/_ministack/health",403), ("/latest/meta-data",403),
    (os.environ["ECS_CONTAINER_METADATA_URI_V4"].split("170.2")[1] + "/task",200)]:
    conn.request("GET",path)
    r=conn.getresponse()
    assert r.status==status,(path,r.status)
    r.read()
""", "/v2/credentials/" + task["_credentials_id"], "/v4/" + task["_metadata_tokens"][0])
    assert not reaches(a, "169.254.169.254", 80)
    run_python(b, """
import socket,struct,sys
name=sys.argv[1]
packet=struct.pack('!6H',42,256,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+bytes([0,0,1,0,1])
for addr in ("169.254.169.253","172.31.0.2"):
    with socket.create_connection((addr,53),3) as tcp:
        tcp.sendall(struct.pack("!H",len(packet))+packet)
        assert tcp.recv(512).endswith(socket.inet_aton(sys.argv[2]))
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
        udp.settimeout(3)
        udp.sendto(packet,(addr,53))
        data,peer=udp.recvfrom(512)
        assert peer[0]==addr and data.endswith(socket.inet_aton(sys.argv[2]))
""", first["PrivateDnsName"], first["PrivateIpAddress"])


@pytest.mark.data_plane
def test_same_cidr_different_endpoints(launch, subnet):
    ec2._vpcs["vpc-second"] = dict(ec2._vpcs[ec2._DEFAULT_VPC_ID], VpcId="vpc-second")
    ec2._subnets["subnet-second"] = dict(ec2._subnets[subnet], VpcId="vpc-second", SubnetId="subnet-second")
    boxes = []
    for vpc, subnet_id, service in [(ec2._DEFAULT_VPC_ID, subnet, "logs"), ("vpc-second", "subnet-second", "ecr.api")]:
        sg = group("sg-" + service, vpc)
        ec2_action("AuthorizeSecurityGroupIngress", GroupId=sg, **permission(sg, 443))
        ec2_action("CreateVpcEndpoint", VpcId=vpc, ServiceName="com.amazonaws.us-east-1." + service,
                   VpcEndpointType="Interface", PrivateDnsEnabled="true",
                   **{"SubnetId.1": subnet_id, "SecurityGroupId.1": sg})
        boxes.append(launch([sg], subnet_id=subnet_id)[0])
    names = ["logs.us-east-1.amazonaws.com", "api.ecr.us-east-1.amazonaws.com"]
    targets = ["Logs_20140328.DescribeLogGroups", "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories"]
    for i, box in enumerate(boxes):
        run_python(box, """
import socket, ssl, os, sys
from h2.connection import H2Connection
from h2.events import ResponseReceived
host, other, correct, wrong = sys.argv[1:]
assert socket.gethostbyname(host) == '172.31.100.4'
try:
    socket.gethostbyname(other)
except socket.gaierror:
    pass
else:
    raise AssertionError(other)
ctx=ssl.create_default_context(cafile=os.environ["AWS_CA_BUNDLE"])
ctx.set_alpn_protocols(["h2"])
for sni in (host,other):
    with ctx.wrap_socket(socket.create_connection((host,443),4),server_hostname=sni) as sock:
        assert sock.selected_alpn_protocol()=="h2"
        client=H2Connection()
        client.initiate_connection()
        for stream,authority,target in [(1,host,correct),(3,host,wrong),(5,other,correct)]:
            client.send_headers(stream,[(':method','POST'),(':scheme','https'),(':authority',authority),
                (':path','/'),('x-amz-target', target),('content-type','application/x-amz-json-1.1')])
            client.send_data(stream,b'{}',end_stream=True)
        sock.sendall(client.data_to_send())
        status={}
        while len(status)<3:
            data=sock.recv(65536)
            assert data
            for event in client.receive_data(data):
                if isinstance(event,ResponseReceived):
                    status[event.stream_id]=dict(event.headers)[b':status']
            sock.sendall(client.data_to_send())
        assert status=={1:b'200' if sni==host else b'403',3:b'403',5:b'403'},status
""", names[i], names[1-i], targets[i], targets[1-i])


def package_client(launch, subnet, fmt):
    from test_codeartifact_packages import host, repositories, token

    repositories()
    client, server = group("sg-client"), group("sg-server")
    ec2_action("CreateVpcEndpoint", VpcId=ec2._DEFAULT_VPC_ID,
               ServiceName="com.amazonaws.us-east-1.codeartifact.repositories",
               VpcEndpointType="Interface", PrivateDnsEnabled="true",
               **{"SubnetId.1": subnet, "SecurityGroupId.1": server})
    ec2_action("AuthorizeSecurityGroupIngress", GroupId=server, **permission(client, 443))
    image = "node:24-bookworm" if fmt == "npm" else "python:3.13-slim"
    box, _, _ = launch([client], client_image="public.ecr.aws/docker/library/" + image)
    return box, {"REGISTRY": f"{host()}/{fmt}/tools/", "TOKEN": token()}


@pytest.mark.data_plane
@pytest.mark.parametrize("fmt", ["npm", "pypi"])
def test_package_install(launch, subnet, monkeypatch, tmp_path, fmt):
    from test_codeartifact_packages import Registry

    registry = Registry(monkeypatch, tmp_path)
    box, env = package_client(launch, subnet, fmt)
    if fmt == "npm":
        registry.npm("demo", "@scope/dep")
        registry.npm("@scope/dep")
        command = """
            cd /tmp
            echo '{}' >package.json
            echo "registry=https://$REGISTRY" >.npmrc
            echo "//$REGISTRY:_authToken=$TOKEN" >>.npmrc
            npm install demo
            npm ci --cache /tmp/empty
            node -e "require('demo');require('@scope/dep')"
        """
    else:
        registry.pypi()
        command = """
            pip install --disable-pip-version-check --index-url "https://aws:$TOKEN@${REGISTRY}simple/" demo-pkg
            python -c 'import demo_pkg; assert demo_pkg.value == 42'
        """
    code, output = box.exec_run(["sh", "-ec", command], environment=env)
    assert code == 0, output


@pytest.mark.parametrize("settings, services", [
    ({}, []),
    ({"LAMBDA_EXECUTOR": "docker", "MINISTACK_CODEBUILD_EXECUTE": "1"}, []),
    ({"MINISTACK_VPC_NETWORK": "1"}, ["bedrock-agentcore", "ecs"]),
    ({"MINISTACK_VPC_NETWORK": "1", "LAMBDA_EXECUTOR": "docker", "MINISTACK_CODEBUILD_EXECUTE": "1"},
     ["bedrock-agentcore", "codebuild", "ecs", "lambda"]),
])
def test_health_lists_the_services_that_can_isolate_a_workload(monkeypatch, settings, services):
    from ministack import app
    from ministack.services import lambda_svc

    for name in ("MINISTACK_VPC_NETWORK", "MINISTACK_CODEBUILD_EXECUTE"):
        monkeypatch.delenv(name, raising=False)
        if name in settings:
            monkeypatch.setenv(name, settings[name])
    monkeypatch.setattr(lambda_svc, "LAMBDA_EXECUTOR", settings.get("LAMBDA_EXECUTOR", "local"))
    status, _, body = app._handle_health_request("/_ministack/health", "request")
    assert status == 200
    assert json.loads(body)["vpc_network"] == services
