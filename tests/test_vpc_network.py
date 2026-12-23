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
        return net.attach(Mock(), Mock(), {"_subnet": subnet, "_vpc_groups": [], "taskArn": "task"})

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

    def start(groups, *, subnet_id=subnet, failure=False, sidecar=False):
        family = "isolated-" + uuid.uuid4().hex[:8]
        containers = [{"image": IMAGE, "entryPoint": ["python"],
                       "command": ["-c", LISTEN], "name": "web",
                       "stopTimeout": 2}]
        if sidecar:
            containers.append({"image": IMAGE, "name": "sidecar", "entryPoint": ["sleep"],
                               "command": ["300"], "stopTimeout": 2})
        ecs._register_task_definition({
            "family": family, "networkMode": "awsvpc", "containerDefinitions": containers,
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
        while not reaches(box, "127.0.0.1", 8081):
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
    eni = net.attach(client, holder, task)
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
