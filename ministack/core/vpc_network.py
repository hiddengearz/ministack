# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
# Copies or substantial portions, including AI-assisted ports or rewrites, must retain this notice (see LICENSE).
"""Isolated IPv4 bridges for workloads. Only the holder gets a veth."""

import functools
import io
import logging
import os
import re
import tarfile
import threading
from ipaddress import IPv4Address, IPv4Network

from ministack.core import container_reaper, vpc_endpoints
from ministack.core.responses import get_account_id, get_region, new_uuid, request_scope

logger = logging.getLogger("vpc_network")


def enabled():
    return os.environ.get("MINISTACK_VPC_NETWORK") == "1"


def _number(value, low, high):
    if not re.fullmatch(r"-1|0|[1-9][0-9]*", str(value)) or not low <= int(value) <= high:
        raise ValueError(f"invalid number {value!r}")
    return int(value)


def _protocol(rule):
    proto = str(rule["IpProtocol"]).lower()
    number = {"tcp": 6, "udp": 17, "icmp": 1}.get(proto, proto)
    number = _number(number, -1, 255)
    if number == -1:
        return ""
    if number in (6, 17):
        start = _number(rule["FromPort"], 0, 65535)
        end = _number(rule["ToPort"], start, 65535)
        ports = str(start) if start == end else f"{start}-{end}"
        return f" {'tcp' if number == 6 else 'udp'} dport {ports}"
    if number == 1:
        kind = _number(rule["FromPort"], -1, 255)
        code = _number(rule["ToPort"], -1, 255)
        if kind != -1:
            return f" icmp type {kind}" + (f" icmp code {code}" if code != -1 else "")
        if code != -1:
            raise ValueError("ICMP code without a type")
    return f" ip protocol {number}"


def _cidr(value):
    # ipaddress also accepts netmasks and hostmasks. Only accept CIDR here.
    if not isinstance(value, str) or not re.fullmatch(r"[0-9.]+/(0|[1-9][0-9]?)", value):
        raise ValueError(f"invalid CIDR {value!r}")
    return str(IPv4Network(value, strict=False))


def _peers(rule, interfaces, groups, prefixes):
    for item in rule.get("IpRanges", []):
        yield _cidr(item["CidrIp"])
    for item in rule.get("PrefixListIds", []):
        prefix = prefixes[item["PrefixListId"]]
        for entry in prefix.get("Entries", [prefix]):
            yield _cidr(entry["Cidr"])
    for pair in rule.get("UserIdGroupPairs", []):
        gid = pair.get("GroupId")
        if not gid and not pair.get("GroupName"):
            raise ValueError("missing group reference")
        for peer in interfaces:
            if pair.get("VpcId", peer["VpcId"]) != peer["VpcId"]:
                continue
            if pair.get("UserId", peer["OwnerId"]) != peer["OwnerId"]:
                continue
            for binding in peer["Groups"]:
                current = binding["GroupId"]
                group = groups.get(current)
                if group is None:
                    continue
                if (current == gid if gid else group.get("GroupName") == pair["GroupName"]):
                    yield str(IPv4Address(peer["PrivateIpAddress"]))
                    break
    if rule.get("Ipv6Ranges"):
        logger.warning("Ignoring IPv6 ranges on an IPv4 bridge")


def _permissions(eni, interfaces, groups, prefixes, outgoing):
    key, field, verdict = (("IpPermissionsEgress", "daddr", "return") if outgoing
                           else ("IpPermissions", "saddr", "accept"))
    for group in eni["Groups"]:
        for rule in groups.get(group["GroupId"], {}).get(key, []):
            try:
                protocol = _protocol(rule)
                peers = list(_peers(rule, interfaces, groups, prefixes))
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                logger.warning("Ignoring invalid security group rule %r: %s", rule, exc)
                continue
            for peer in peers:
                yield f"ip {field} {peer}{protocol} {verdict}"


def _port(eni):
    # Linux interface names are at most 15 bytes. Only generated hex ids enter nft.
    suffix = eni["NetworkInterfaceId"].removeprefix("eni-")
    if not re.fullmatch("[0-9a-f]{17}", suffix):
        raise ValueError("Invalid network interface id")
    return "e" + suffix[-14:]


DROP_ALL = """flush ruleset
table bridge vpc {
 chain input { type filter hook input priority 0; policy drop; }
 chain forward { type filter hook forward priority 0; policy drop; }
}
"""


def compile_rules(cidr, interfaces, groups, prefixes, destinations=()):
    """Validate before the bridge learns a MAC. Egress returns to the caller
    only on success, then the destination gets the final say on ingress.
    """
    cidr = IPv4Network(cidr)
    guards, chains, outgoing, incoming = [], [], [], []
    local = [
        "ether type arp accept",
        "ct state invalid drop",
        "ether type ip ip frag-off & 0x3fff != 0 drop",
        f"ip daddr {{ {cidr[2]}, 169.254.169.253 }} udp dport 53 accept",
        f"ip daddr {{ {cidr[2]}, 169.254.169.253 }} tcp dport 53 accept",
    ]
    interfaces = list(interfaces)
    peers = interfaces + [e for _, _, e in destinations if e]
    for _, _, endpoint in destinations:
        if endpoint:
            chains.extend([
                f"chain in_{_port(endpoint)} {{",
                "ct state established accept",
                *_permissions(endpoint, peers, groups, prefixes, False), "}",
            ])
    for eni in interfaces:
        port = _port(eni)
        mac = eni["MacAddress"]
        ip = IPv4Address(eni["PrivateIpAddress"])
        if ip not in cidr or not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
            raise ValueError("Invalid interface binding")
        source = f'iifname "{port}" ether saddr {mac}'
        kind = eni.get("InterfaceType", "interface")
        if kind == "interface":
            local.append(f'iifname "{port}" ip daddr 169.254.170.2 tcp dport 80 accept')
        elif kind == "agentic_ai":
            local.append(f'iifname "{port}" ip daddr 169.254.169.254 tcp dport 80 accept')
        guards.extend([
            f"{source} ether type ip ip saddr {ip} accept",
            f"{source} ether type arp arp htype 1 arp ptype ip arp hlen 6 arp plen 4 "
            f"arp operation {{ request, reply }} arp saddr ether {mac} arp saddr ip {ip} "
            f"arp daddr ip {cidr} accept",
        ])
        chains.extend([
            f"chain out_{port} {{",
            "ct state established,related return",
            *_permissions(eni, peers, groups, prefixes, True),
            "drop", "}",
            f"chain in_{port} {{",
            "ct state established,related accept",
            *_permissions(eni, peers, groups, prefixes, False),
            "}",
        ])
        for ep, address, endpoint in destinations:
            if endpoint or vpc_endpoints.routed(ep, eni):
                match = f'iifname "{port}" ip daddr {IPv4Address(address)} tcp dport 443'
                local.append(f"{match} jump out_{port}")
                verdict = f"jump in_{_port(endpoint)}" if endpoint else "accept"
                local.append(f"{match} {verdict}")
        outgoing.append(f'iifname "{port}" jump out_{port}')
        incoming.append(f'oifname "{port}" ether daddr {mac} ip daddr {ip} jump in_{port}')
    return "\n".join([
        "flush ruleset", "table bridge vpc {",
        "chain guard { type filter hook prerouting priority -300; policy drop;",
        *guards, "}",
        *chains,
        "chain input { type filter hook input priority 0; policy drop;", *local, "}",
        "chain forward { type filter hook forward priority 0; policy drop;",
        "ether type arp accept", "ct state invalid drop", *outgoing, *incoming,
        "}", "}", "",
    ])


def _exec(container, *args):
    code, output = container.exec_run(list(args))
    if code != 0:
        raise RuntimeError(f"{args[0]} failed: {output.decode(errors='replace')}")


def _delete_flows(router, direction, ip):
    code, output = router.exec_run(["conntrack", "-D", direction, ip])
    # An empty delete and errors such as permission denied both exit 1.
    if code == 1 and re.fullmatch(
        rb"conntrack v\S+ \(conntrack-tools\): 0 flow entries have been deleted\.", output.strip()
    ):
        return
    if code != 0:
        raise RuntimeError(f"conntrack {direction} failed: {output.decode(errors='replace')}")


def _load(router, rules):
    # Avoid shell interpolation and exec's argument length limit. 'flush' and
    # replacement are part of the same nft transaction in this private netns.
    data = rules.encode()
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        item = tarfile.TarInfo("bridge.nft")
        item.size = len(data)
        tar.addfile(item, io.BytesIO(data))
    if not router.put_archive("/tmp", archive.getvalue()):
        raise RuntimeError("Cannot copy VPC rules")
    _exec(router, "nft", "-f", "/tmp/bridge.nft")


class Network:
    def __init__(self, router, cidr):
        self.router = router
        self.cidr = cidr
        self.interfaces = {}
        self.reserved_ips = set()
        self.rules = None
        self.addresses = set()
        self.tasks = {}
        self.relay = None

    def release_ip(self, ip):
        # Either endpoint can have initiated the connection. Combining the
        # filters in one command would require both endpoints to match.
        for direction in ("--orig-src", "--orig-dst"):
            try:
                _delete_flows(self.router, direction, ip)
            except Exception:
                self.reserved_ips.add(ip)
                logger.exception("Cannot clear connections for %s, reserving it in namespace %s",
                                 ip, self.router.id)

    def reload(self, *, attaching=False):
        from ministack.services import ec2

        try:
            prefixes = {p["PrefixListId"]: p for p in ec2._get_aws_managed_prefix_lists()}
            prefixes.update(ec2._prefix_lists.items())
            vpc = next(iter(self.interfaces.values()))["VpcId"] if self.interfaces else None
            destinations = list(vpc_endpoints.destinations(vpc))
            addresses = {ip for _, ip, _ in destinations}
            if addresses.intersection(self.tasks):
                raise ValueError("Overlapping task and endpoint addresses")
            for _, ip, endpoint in destinations:
                if (IPv4Address(ip) in IPv4Network(self.cidr)) != bool(endpoint):
                    raise ValueError("Invalid endpoint address for VPC")
            for ip in addresses - self.addresses:
                _exec(self.router, "ip", "addr", "replace", f"{IPv4Address(ip)}/32", "dev", "br0")
                self.addresses.add(ip)
            rules = compile_rules(self.cidr, self.interfaces.values(), ec2._security_groups, prefixes,
                                  destinations)
            if self.rules != rules:
                _load(self.router, rules)
                self.rules = rules
            for ip in self.addresses - addresses:
                _exec(self.router, "ip", "addr", "del", f"{ip}/32", "dev", "br0")
                self.addresses.remove(ip)
                self.release_ip(ip)
        except Exception:
            self.rules = None
            logger.exception("Cannot update VPC %s, blocking all traffic", self.router.id)
            try:
                _load(self.router, DROP_ALL)
            except Exception:
                logger.exception("Cannot load drop rules, removing the VPC bridge")
                self.close()
            if attaching:
                raise

    def recover_relay(self, failed):
        from ministack.core.vpc_relay import Relay

        with _lock:
            if self.relay is not failed or not self.tasks:
                return
            try:
                self.relay = Relay(self, str(IPv4Network(self.cidr)[2]))
                logger.info("VPC relay restored for %s", self.router.id)
            except Exception:
                logger.exception("Cannot restore DNS and endpoints for %s. Stop and restart tasks in this VPC.",
                                 self.router.id)

    def close(self):
        self.rules = None
        if self.relay:
            self.relay.close()
            self.relay = None
        try:
            self.router.remove(force=True, v=True)
        except Exception:
            logger.exception("Failed to remove VPC namespace %s", self.router.id)


# Serialize changes with compilation and link setup. Docker calls here never
# invoke workload code or call the gateway. No ECS task lock is taken here.
_lock = threading.RLock()
_networks = {}


def reserved_ips(vpc_id):
    """Addresses unsafe to reuse in this namespace. Caller holds the attachment lock."""
    network = _networks.get((get_account_id(), get_region(), vpc_id))
    return network.reserved_ips.copy() if network else set()


def refresh():
    with _lock:
        for (account, region, _), network in _networks.items():
            if (account, region) == (get_account_id(), get_region()):
                network.reload()


def changes_rules(handler):
    """EC2 and CloudFormation share records but have separate writers."""
    @functools.wraps(handler)
    def update(*args, **kwargs):
        if not enabled():
            return handler(*args, **kwargs)
        with _lock:
            try:
                return handler(*args, **kwargs)
            finally:
                refresh()
    return update


def reset():
    with _lock:
        for network in _networks.values():
            network.close()
        _networks.clear()


def _own_image(client):
    # Pin helpers to the gateway's immutable image id, never a workload tag.
    return client.containers.get(os.environ["HOSTNAME"]).attrs["Image"]


def _create(client, cidr):
    router = client.containers.run(
        _own_image(client), entrypoint=["sleep"], command=["infinity"], detach=True,
        labels=container_reaper.own_labels("ecs"), network="none",
        cap_drop=["ALL"], cap_add=["NET_ADMIN"], healthcheck={"test": ["NONE"]},
        sysctls={"net.ipv4.ip_unprivileged_port_start": "0", "net.ipv4.ip_forward": "0", "net.ipv6.conf.all.disable_ipv6": "1",
                 "net.ipv6.conf.default.disable_ipv6": "1"},
    )
    network = Network(router, cidr)
    try:
        # Without its own address a bridge takes one from its ports, so it changes as workloads come and go and
        # the others keep sending DNS and endpoint traffic to the old one until their neighbor entry expires.
        # A workload's address starts 02:00, so none can be this one.
        _exec(router, "ip", "link", "add", "br0", "address", "02:01:00:00:00:01", "type", "bridge")
        from ministack.core.vpc_relay import Relay
        resolver = str(IPv4Network(cidr)[2])
        for address in (resolver, "169.254.169.253", "169.254.170.2", "169.254.169.254"):
            _exec(router, "ip", "addr", "add", f"{address}/32", "dev", "br0")
        _exec(router, "ip", "link", "set", "br0", "up")
        network.relay = Relay(network, resolver)
        return network
    except Exception:
        network.close()
        raise


def _connect(client, network, holder, eni, subnet):
    holder.reload()
    pid = int(holder.attrs["State"]["Pid"])
    if pid <= 1:
        raise RuntimeError("Task network holder has exited")
    # The helper is the only process that needs to cross namespaces. Use
    # positional arguments so no request fields are interpreted by the shell.
    client.containers.run(
        network.router.attrs["Image"], network_mode=f"container:{network.router.id}",
        pid_mode="host", privileged=True, remove=True, labels=container_reaper.own_labels("ecs"),
        entrypoint=["sh", "-ec"], command=[
            """
            ip addr replace "$5/$6" dev br0
            ip link add "$1" type veth peer name eth0 address "$2" netns "$3"
            ip link set "$1" master br0
            nsenter -t "$3" -n sh -ec '
                echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6
                echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6
                ip addr add "$1/$2" dev eth0
                ip link set eth0 up
                ip route replace "$4" dev eth0
                ip route add default via "$3"
            ' sh "$4" "$6" "$5" "$7"
            ip link set "$1" up
            """,
            "sh", _port(eni), eni["MacAddress"], str(pid), eni["PrivateIpAddress"],
            str(subnet[1]), str(subnet.prefixlen), network.cidr,
        ],
    )


def attach(client, holder, subnet_id, groups, description, interface_type, metadata):
    """One live binding. Only service code supplies the metadata record."""
    from ministack.services import ec2

    with _lock:
        eni = ec2.allocate_interface(subnet_id, groups, description, interface_type)
        try:
            vpc_id = eni["VpcId"]
            key = (get_account_id(), get_region(), vpc_id)
            if key not in _networks:
                _networks[key] = _create(client, ec2._vpcs[vpc_id]["CidrBlock"])
            network = _networks[key]
            network.interfaces[eni["NetworkInterfaceId"]] = eni
            network.tasks[eni["PrivateIpAddress"]] = metadata
            network.reload(attaching=True)
            subnet = IPv4Network(ec2._subnets[eni["SubnetId"]]["CidrBlock"])
            _connect(client, network, holder, eni, subnet)
            return eni
        except Exception:
            detach(eni["NetworkInterfaceId"])
            raise


def detach(eni_id):
    from ministack.services import ec2

    with _lock:
        eni = ec2._network_interfaces.get(eni_id)
        if not eni:
            return
        key = (get_account_id(), get_region(), eni["VpcId"])
        network = _networks.get(key)
        if network:
            network.interfaces.pop(eni_id, None)
            network.tasks.pop(eni["PrivateIpAddress"], None)
            if network.interfaces:
                network.reload()
                network.release_ip(eni["PrivateIpAddress"])
            else:
                # Destroying the namespace discards its entire conntrack table.
                _networks.pop(key).close()
        ec2._network_interfaces.pop(eni_id, None)


def record_attachment(task, eni):
    attachment = new_uuid()
    ip = eni["PrivateIpAddress"]
    details = {
        "subnetId": eni["SubnetId"], "networkInterfaceId": eni["NetworkInterfaceId"],
        "macAddress": eni["MacAddress"], "privateDnsName": eni["PrivateDnsName"],
        "privateIPv4Address": ip,
    }
    task["_vpc_eni"] = eni["NetworkInterfaceId"]
    task["_container_ip"] = ip
    task["availabilityZone"] = eni["AvailabilityZone"]
    task["attachments"] = [{
        "id": attachment, "type": "ElasticNetworkInterface", "status": "ATTACHED",
        "details": [{"name": k, "value": v} for k, v in details.items()],
    }]
    for container in task["containers"]:
        container["networkInterfaces"] = [{"attachmentId": attachment, "privateIpv4Address": ip}]


class Workload:
    """An isolated holder for a single service container. Cleanup can run in any tenant."""
    def __init__(self, client, subnets, groups, description, interface_type, labels, mmds=None):
        from ministack.services import ec2

        self.scope = get_account_id(), get_region()
        self.metadata = {"mmds": mmds}
        self.role = mmds
        self.eni = None
        self.holder = None
        if not subnets:
            raise ValueError("VPC networking requires subnets")
        vpcs = {ec2._subnets[s]["VpcId"] for s in subnets}
        if len(vpcs) != 1:
            raise ValueError("All subnets must belong to one VPC")
        resolver = IPv4Network(ec2._vpcs[vpcs.pop()]["CidrBlock"])[2]
        try:
            self.holder = client.containers.create(
                _own_image(client), entrypoint=["sleep"], command=["infinity"],
                network="none", dns=[str(resolver)], dns_search=["."], user="65534:65534",
                labels={**labels, "ministack.vpc.holder": "true"}, cap_drop=["ALL"],
                read_only=True, healthcheck={"test": ["NONE"]})
            self.holder.start()
            with _lock:
                # Prefer the least occupied subnet, including when other sessions end.
                counts = {s: 0 for s in subnets}
                for eni in ec2._network_interfaces.values():
                    if eni.get("SubnetId") in counts:
                        counts[eni["SubnetId"]] += 1
                subnet = min(counts, key=counts.get)
                self.eni = attach(client, self.holder, subnet, groups, description, interface_type, self.metadata)
                self.metadata["_vpc_eni"] = self.eni["NetworkInterfaceId"]
        except Exception:
            self.close()
            raise

    def configure(self, kwargs):
        kwargs.update(network_mode=f"container:{self.holder.id}", cap_drop=["NET_RAW", "NET_ADMIN"],
                      security_opt=["no-new-privileges:true"])
        kwargs.pop("extra_hosts", None)
        env = kwargs["environment"]
        env.pop("AWS_ENDPOINT_URL", None)
        env.update(AWS_REGION=self.scope[1], AWS_DEFAULT_REGION=self.scope[1])

    def close(self):
        with request_scope(*self.scope):
            if self.eni:
                detach(self.eni["NetworkInterfaceId"])
                self.eni = None
            if self.role:
                self.role.close()
            if self.holder:
                try:
                    self.holder.remove(force=True, v=True)
                except Exception:
                    logger.exception("Could not remove network holder %s", self.holder.id)
                self.holder = None
