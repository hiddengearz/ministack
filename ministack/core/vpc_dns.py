# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""Authoritative local answers only. No socket or recursive DNS client."""
import logging
import struct
from ipaddress import IPv4Address, IPv6Address
from itertools import chain

from ministack.core import vpc_endpoints
from ministack.core.responses import get_region
from ministack.services import ec2, route53
from ministack.services import route53resolver as fw

logger = logging.getLogger("vpc_dns")
TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
         28: "AAAA", 33: "SRV", 35: "NAPTR", 39: "DNAME", 43: "DS", 46: "RRSIG",
         48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA"}


def _name(value):
    return value.lower().rstrip(".")


def matches(pattern, name):
    pattern = _name(pattern)
    return pattern in ("*", name) or (pattern.startswith("*.") and name.endswith(pattern[1:]))


def firewall(vpc, name, kind):
    def priority(item):
        return int(item["Priority"])

    name = _name(name)
    groups = (a for a in fw._associations.values() if a["VpcId"] == vpc)
    for group in sorted(groups, key=priority):
        for rule in sorted(fw._rules[group["FirewallRuleGroupId"]], key=priority):
            if rule.get("Qtype") and rule["Qtype"].upper() != kind:
                continue
            if any(matches(p, name) for p in fw._domains[rule["FirewallDomainListId"]]):
                if rule["Action"] == "ALERT":
                    logger.warning("DNS Firewall alert in %s for %s %r", vpc, kind, name)
                elif rule["Action"] not in ("ALLOW", "BLOCK"):
                    raise ValueError("Unknown DNS Firewall action")
                return rule
    return {}


def _records(vpc, name):
    region = get_region()
    with route53._lock:
        zones = [z for z in route53._zones.values() if z["private"]
                 and {"VPCId": vpc, "VPCRegion": region} in z["vpcs"]
                 and ("." + name).endswith("." + _name(z["name"]))]
        if zones:
            zone = max(zones, key=lambda z: len(z["name"]))
            records = route53._records[zone["id"]]
            return ([r for r in records if _name(r["Name"]) == name]
                    or [r for r in records if matches(r["Name"], name)])
    addresses = []
    for ep, ip, eni in vpc_endpoints.destinations(vpc):
        if eni:
            entries = ep["DnsEntries"]
            names = [entries[0]["DnsName"], entries[1 + ep["NetworkInterfaceIds"].index(
                eni["NetworkInterfaceId"])]["DnsName"]]
            if ep.get("PrivateDnsEnabled") and ec2._dns_hostnames(ec2._vpcs[vpc]):
                names.extend(vpc_endpoints.private_names(vpc_endpoints.service_of(ep), region))
        else:
            names = vpc_endpoints.private_names("s3", region)
        if any(matches(p, name) for p in names):
            addresses.append(ip)
    if name.startswith("ip-"):
        for item in chain(ec2._network_interfaces.values(), ec2._instances.values()):
            if item.get("VpcId") != vpc or item.get("State", {}).get("Name") == "terminated":
                continue
            ip = item.get("PrivateIpAddress")
            if ip:
                host = ec2._private_dns_name(ip)
                if name in (host, host.split(".")[0]) and ip not in addresses:
                    addresses.append(ip)
    return [dict(Type="A", ResourceRecords=addresses)] if addresses else []


def encode(name):
    labels = _name(name).encode("ascii").split(b".")
    if any(not 0 < len(label) <= 63 for label in labels) or len(name) > 254:
        raise ValueError("Invalid DNS name")
    return b"".join(bytes([len(part)]) + part for part in labels) + b"\0"


def _rdata(kind, value):
    if kind in ("CNAME", "NS", "PTR"):
        return encode(value)
    if kind in ("A", "AAAA"):
        return (IPv4Address if kind == "A" else IPv6Address)(value).packed
    if kind == "TXT":
        data = value.strip('"').encode()
        return bytes([len(data)]) + data
    if kind in ("MX", "SRV", "SOA"):
        parts = value.split()
        if kind == "SOA":
            return encode(parts[0]) + encode(parts[1]) + struct.pack("!5I", *map(int, parts[2:]))
        return struct.pack("!H" if kind == "MX" else "!3H", *map(int, parts[:-1])) + encode(parts[-1])
    return None


def _rr(name, kind, ttl, data):
    number = next(k for k, v in TYPES.items() if v == kind)
    return encode(name) + struct.pack("!HHIH", number, 1, int(ttl), len(data)) + data


def _resolve(vpc, name, kind):
    answers, trusted, alias = [], False, None
    for _ in range(12):
        try:
            rule = {} if trusted else firewall(vpc, name, kind)
            if rule.get("Action") == "BLOCK":
                mode = rule["BlockResponse"]
                if mode == "OVERRIDE":
                    return 0, [_rr(name, "CNAME", rule["BlockOverrideTtl"], encode(rule["BlockOverrideDomain"]))]
                return {"NXDOMAIN": 3, "NODATA": 0}[mode], []
            trusted |= rule.get("FirewallDomainRedirectionAction") == "TRUST_REDIRECTION_DOMAIN"
        except Exception:
            logger.exception("DNS Firewall evaluation failed in %s", vpc)
            if fw._firewall_configs.get(vpc, {}).get("FirewallFailOpen") != "ENABLED":
                return 2, []
        records = _records(vpc, name)
        if not records:
            return (0 if answers else 3), answers
        target = None
        for record in records:
            rtype = record["Type"]
            if rtype != "CNAME" and kind not in ("ANY", rtype):
                continue
            if record.get("AliasTarget"):
                alias = alias or name
                target = _name(record["AliasTarget"]["DNSName"])
                continue
            for value in record.get("ResourceRecords", []):
                data = _rdata(rtype, value)
                if data is not None:
                    answers.append(_rr(alias or name, rtype, record.get("TTL", 10), data))
                if rtype == "CNAME" and kind != "CNAME":
                    alias = None
                    target = _name(value)
        if not target:
            return 0, answers
        name = target
    return 2, []


def answer(vpc, packet, tcp=False):
    if not ec2._vpcs[vpc].get("EnableDnsSupport", True):
        return None
    try:
        ident, flags, questions, _, _, _ = struct.unpack_from("!6H", packet)
        if questions != 1 or flags & 0xf800:
            return None
        offset, labels = 12, []
        while size := packet[offset]:
            end = offset + size + 1
            label = packet[offset + 1:end].decode("ascii")
            if size > 63 or end > 266 or "." in label or "\0" in label:
                return None
            labels.append(label)
            offset = end
        number, qclass = struct.unpack_from("!HH", packet, offset + 1)
        if qclass != 1:
            return None
    except (IndexError, UnicodeError, struct.error):
        return None
    question = packet[12:offset + 5]
    try:
        code, records = _resolve(vpc, ".".join(labels).lower(), TYPES.get(number, f"TYPE{number}"))
    except Exception:
        logger.exception("Local DNS lookup failed")
        code, records = 2, []
    flags = 0x8080 | (flags & 256) | code
    if 12 + len(question) + sum(map(len, records)) > (65535 if tcp else 512):
        flags |= 512
        records = []
    return struct.pack("!6H", ident, flags, 1, len(records), 0, 0) + question + b"".join(records)
