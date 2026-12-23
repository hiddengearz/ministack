# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""EC2 endpoint records and the local destinations of one isolated VPC."""
import json
from ipaddress import IPv4Network

from ministack.core.responses import get_region

# Only expose routes audited for endpoint dispatch. In particular the API
# Gateway management API is never a synonym for invoking an API.
STANDARD = ("ec2", "events", "kinesis", "kms", "lambda", "logs", "monitoring",
            "secretsmanager", "sns", "sqs", "ssm", "sts")
ROUTES = {**{name: name for name in STANDARD}, "ecr.api": "ecr", "ecr.dkr": "registry",
          "codeartifact.api": "codeartifact", "codeartifact.repositories": "packages",
          "execute-api": "execute-api", "s3": "s3"}


def permits(service, route):
    return service in ROUTES and ROUTES[service] == route


def service_of(ep):
    prefix = f"com.amazonaws.{get_region()}."
    name = ep["ServiceName"]
    return name[len(prefix):] if name.startswith(prefix) else None


def private_names(service, region):
    suffix = f"{region}.amazonaws.com"
    if service == "s3":
        names = [f"s3.{suffix}", f"s3.dualstack.{suffix}"]
        if region == "us-east-1":
            names.append("s3.amazonaws.com")
        return names + ["*." + name for name in names]
    label = {"ecr.api": "api.ecr", "ecr.dkr": "*.dkr.ecr", "execute-api": "*.execute-api",
             "codeartifact.api": "codeartifact", "codeartifact.repositories": "*.d.codeartifact"}.get(service, service)
    return [f"{label}.{suffix}"]


def endpoint_suffix(service, region):
    return f"{service}.{region}.vpce.amazonaws.com"


def certificate_names(regions):
    return [name for region in regions for service in ROUTES
            for name in [*private_names(service, region), "*." + endpoint_suffix(service, region)]]


def install(ep):
    """Called under changes_rules. Stage additions before releasing any old ENIs."""
    from ministack.services import ec2
    eid, vpc = ep["VpcEndpointId"], ep["VpcId"]
    old = ec2._vpc_endpoints.get(eid, {})
    existing = {eni["SubnetId"]: eni for key in old.get("NetworkInterfaceIds", [])
                if (eni := ec2._network_interfaces.get(key)) and eni.get("_endpoint") == eid}
    if vpc not in ec2._vpcs or old.get("VpcId", vpc) != vpc:
        raise ValueError("Invalid endpoint VPC")
    if isinstance(ep.get("PolicyDocument"), dict):
        ep["PolicyDocument"] = json.dumps(ep["PolicyDocument"])
    enis, created = [], []
    entries = []
    if ep["VpcEndpointType"] == "Interface":
        groups = ep.get("GroupIds") or [ec2._vpcs[vpc]["DefaultSecurityGroupId"]]
        bindings = ec2._interface_groups(vpc, groups)
        ep["GroupIds"] = groups
        ep.setdefault("PrivateDnsEnabled", False)
        try:
            for subnet in dict.fromkeys(ep.get("SubnetIds", [])):
                if ec2._subnets.get(subnet, {}).get("VpcId") != vpc:
                    raise ValueError("Invalid endpoint subnet")
                eni = existing.get(subnet)
                if not eni:
                    eni = ec2.allocate_task_interface(subnet, groups, eid)
                    created.append(eni["NetworkInterfaceId"])
                    eni.pop("_ecs_task")
                    eni.update(InterfaceType="vpc_endpoint", Description=f"VPC Endpoint Interface {eid}",
                               _endpoint=eid)
                enis.append(eni)
            service = service_of(ep)
            if service in ROUTES:
                suffix = endpoint_suffix(service, get_region())
                names = [f"{eid}.{suffix}"] + [f"{eid}-{e['AvailabilityZone']}.{suffix}" for e in enis]
                if ep["PrivateDnsEnabled"]:
                    names.extend(private_names(service, get_region()))
                entries = [dict(DnsName=name, HostedZoneId="Z" + eid[5:].upper()) for name in names]
        except Exception:
            for key in created:
                ec2._network_interfaces.pop(key, None)
            raise
        for eni in enis:
            eni["Groups"] = bindings
    ep.update(NetworkInterfaceIds=[e["NetworkInterfaceId"] for e in enis], DnsEntries=entries)
    ec2._vpc_endpoints[eid] = ep
    for eni in existing.values():
        if eni["NetworkInterfaceId"] not in ep["NetworkInterfaceIds"]:
            ec2._network_interfaces.pop(eni["NetworkInterfaceId"], None)


def remove(eid):
    from ministack.services import ec2
    ep = ec2._vpc_endpoints.pop(eid, {})
    for key in ep.get("NetworkInterfaceIds", []):
        if ec2._network_interfaces.get(key, {}).get("_endpoint") == eid:
            ec2._network_interfaces.pop(key)


def s3_address():
    from ministack.services import ec2
    prefix = ec2._resolve_aws_pl(f"com.amazonaws.{get_region()}.s3")
    return str(IPv4Network(prefix["Cidr"])[1])


def destinations(vpc):
    from ministack.services import ec2
    for ep in ec2._vpc_endpoints.values():
        service = service_of(ep)
        if ep["VpcId"] != vpc or service not in ROUTES:
            continue
        if ep["VpcEndpointType"] == "Interface":
            for key in ep.get("NetworkInterfaceIds", []):
                eni = ec2._network_interfaces.get(key)
                if eni and eni.get("_endpoint") == ep["VpcEndpointId"] and eni["VpcId"] == vpc:
                    yield ep, eni["PrivateIpAddress"], eni
        elif ep["VpcEndpointType"] == "Gateway" and service == "s3":
            yield ep, s3_address(), None


def routed(ep, task):
    from ministack.services import ec2
    vpc = task["VpcId"]
    tables = [r["RouteTableId"] for r in ec2._route_tables.values() if r["VpcId"] == vpc
              for a in r.get("Associations", []) if a.get("SubnetId") == task["SubnetId"]]
    if not tables:
        tables = [r["RouteTableId"] for r in ec2._route_tables.values() if r["VpcId"] == vpc
                  for a in r.get("Associations", []) if a.get("Main")]
    return len(tables) == 1 and tables[0] in ep.get("RouteTableIds", []) and (
        ec2._route_tables.get(tables[0], {}).get("VpcId") == vpc)
