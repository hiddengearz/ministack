"""Local contracts based on AWS documentation. No calls to AWS."""
import struct
import uuid

import pytest

from ministack.core import vpc_dns as dns
from ministack.core import vpc_endpoints as endpoints
from ministack.core.responses import request_scope
from ministack.services import ec2, route53
from ministack.services import route53resolver as fw


@pytest.fixture(scope="session")
def reset_server():
    pass


@pytest.fixture
def vpc(monkeypatch):
    monkeypatch.setenv("MINISTACK_VPC_NETWORK", "1")
    with request_scope(str(uuid.uuid4().int)[:12], "us-east-1"):
        ec2._ensure_defaults_initialized()
        yield ec2._DEFAULT_VPC_ID


def rule(vpc, domains, action="BLOCK", priority=10, group=100, **options):
    key = str(group)
    fw._associations[key] = dict(VpcId=vpc, Priority=group, FirewallRuleGroupId=key)
    name = f"{group}-{priority}"
    fw._domains[name] = domains
    fw._rules.setdefault(key, []).append(dict(FirewallDomainListId=name, Priority=priority,
                                              Action=action, **options))


def test_priorities_and_qtype(vpc):
    rule(vpc, ["*."], group=200, priority=1, BlockResponse="NXDOMAIN")
    rule(vpc, ["*.test."], "ALERT", priority=20)
    rule(vpc, ["a.test."], "ALLOW", Qtype="A")
    assert dns.firewall(vpc, "A.Test", "A")["Action"] == "ALLOW"
    assert dns.firewall(vpc, "a.test", "AAAA")["Action"] == "ALERT"
    assert dns.firewall(vpc, "b.a.test", "A")["Action"] == "ALERT"
    assert dns.firewall(vpc, "test", "A")["Action"] == "BLOCK"


def query(vpc, name, kind=1):
    packet = struct.pack("!6H", 10, 256, 1, 0, 0, 0) + dns.encode(name) + struct.pack("!HH", kind, 1)
    return dns.answer(vpc, packet)


@pytest.mark.parametrize("mode", ["NODATA", "NXDOMAIN", "OVERRIDE"])
def test_wire_and_live_changes(vpc, mode, monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: pytest.fail("upstream lookup"))
    assert query(vpc, "example.org")[3] & 15 == 3
    rule(vpc, ["*"], BlockResponse=mode, BlockOverrideDomain="sink.test", BlockOverrideTtl=17)
    data = query(vpc, "example.org")
    assert data[3] & 15 == (3 if mode == "NXDOMAIN" else 0)
    assert int.from_bytes(data[6:8], "big") == (mode == "OVERRIDE")
    if mode == "OVERRIDE":
        assert data.endswith(dns.encode("sink.test"))
    fw._domains.clear()
    assert query(vpc, "example.org")[3] & 15 == 2
    fw._firewall_configs[vpc] = {"FirewallFailOpen": "ENABLED"}
    assert query(vpc, "example.org")[3] & 15 == 3
    ec2._vpcs[vpc]["EnableDnsSupport"] = False
    assert query(vpc, "example.org") is None


def test_private_zone_chain(vpc):
    route53._zones["z"] = dict(id="z", name="test.", private=True, vpcs=[dict(VPCId=vpc, VPCRegion="us-east-1")])
    route53._records["z"] = [dict(Name="one.test.", Type="CNAME", ResourceRecords=["two.test."]),
                             dict(Name="two.test.", Type="A", ResourceRecords=["10.0.0.7"])]
    rule(vpc, ["one.test"], "ALLOW")
    rule(vpc, ["two.test"], priority=20, BlockResponse="NXDOMAIN")
    assert query(vpc, "one.test")[3] & 15 == 3
    fw._rules["100"][0]["FirewallDomainRedirectionAction"] = "TRUST_REDIRECTION_DOMAIN"
    assert query(vpc, "one.test").endswith(bytes([10, 0, 0, 7]))
    assert query(vpc, "two.test")[3] & 15 == 3


@pytest.mark.parametrize("service,route", [
    ("logs", "logs"), ("ecr.api", "ecr"), ("ecr.dkr", "registry"),
    ("execute-api", "execute-api"), ("s3", "s3"),
])
def test_service_boundary(service, route):
    for candidate in ("logs", "ecr", "registry", "execute-api", "apigateway", "s3", "iam", "imds", None):
        assert endpoints.permits(service, candidate) == (candidate == route)
    assert not endpoints.permits("unknown", "unknown")


def test_interface_lifecycle(vpc):
    subnet = next(iter(ec2._subnets))
    ep = dict(VpcEndpointId="vpce-test", VpcId=vpc, VpcEndpointType="Interface",
              SubnetIds=[subnet], ServiceName="com.amazonaws.us-east-1.logs")
    endpoints.install(ep)
    [eni_id] = ep["NetworkInterfaceIds"]
    eni = ec2._network_interfaces[eni_id]
    assert eni["RequesterManaged"] and eni["InterfaceType"] == "vpc_endpoint"
    assert eni["Groups"][0]["GroupId"] == ec2._DEFAULT_SG_ID
    name = "logs.us-east-1.amazonaws.com"
    assert query(vpc, name)[3] & 15 == 3
    assert query(vpc, ep["DnsEntries"][0]["DnsName"])[7] == 1
    endpoints.install(dict(ep, PrivateDnsEnabled=True))
    assert query(vpc, name)[7] == 1
    ec2._vpcs[vpc]["EnableDnsHostnames"] = False
    assert query(vpc, name)[3] & 15 == 3
    assert query(vpc, ep["DnsEntries"][0]["DnsName"])[7] == 1
    ec2._vpcs[vpc]["EnableDnsHostnames"] = True
    assert query(vpc, name)[7] == 1
    endpoints.remove("vpce-test")
    assert eni_id not in ec2._network_interfaces
    assert query(vpc, name)[3] & 15 == 3


def test_cloudformation_endpoint_and_rollback(vpc):
    from ministack.services.cloudformation import provisioners as cfn
    props = dict(VpcEndpointType="Interface", VpcId=vpc, ServiceName="com.amazonaws.us-east-1.logs",
                 SubnetIds=[ec2._DEFAULT_SUBNET_ID], PrivateDnsEnabled=True)
    key, attrs = cfn._ec2_vpc_endpoint_create("Logs", props, "stack")
    [first] = attrs["NetworkInterfaceIds"]
    assert attrs["DnsEntries"][0].split(":")[1].startswith(key)
    update = dict(props, SubnetIds=[ec2._DEFAULT_SUBNET_ID, ec2._DEFAULT_SUBNET_ID_B])
    _, updated = cfn._ec2_vpc_endpoint_update(key, props, update, "stack")
    assert len(updated["NetworkInterfaceIds"]) == 2
    assert first in updated["NetworkInterfaceIds"]
    assert query(vpc, "logs.us-east-1.amazonaws.com")[7] == 2
    with pytest.raises(ValueError):
        cfn._ec2_vpc_endpoint_update(key, update, dict(props, SubnetIds=[ec2._DEFAULT_SUBNET_ID_C, "wrong"]), "stack")
    assert set(ec2._network_interfaces) == set(updated["NetworkInterfaceIds"])
    cfn._ec2_vpc_endpoint_delete(key, update)
    assert not ec2._network_interfaces


def test_endpoint_policy_context(vpc):
    from ministack.core import iam_evaluator as iam
    from ministack.core.responses import get_account_id
    from ministack.core.vpc_gateway import allows
    policy = {"Statement": [{"Effect": "Allow", "Principal": "*", "Resource": "*", "Action": "logs:*",
                             "Condition": {"StringEquals": {"aws:SourceVpc": vpc, "aws:SourceVpce": "vpce-a"}}}]}
    endpoint = dict(VpcId=vpc, VpcEndpointId="vpce-a", PolicyDocument=policy)
    token = iam.request_endpoint.set(endpoint)
    try:
        assert allows(policy, get_account_id(), [("logs:DescribeLogGroups", "*")])
        endpoint["VpcEndpointId"] = "vpce-b"
        assert not allows(policy, get_account_id(), [("logs:DescribeLogGroups", "*")])
    finally:
        iam.request_endpoint.reset(token)


@pytest.mark.parametrize("service", endpoints.ROUTES)
def test_dispatch_refuses_wrong_route(vpc, service):
    import asyncio

    from ministack.core.vpc_gateway import _route
    ep = dict(VpcId=vpc, ServiceName="com.amazonaws.us-east-1." + service)
    name = endpoints.private_names(service, "us-east-1")[0].replace("*", "demo")
    other = "iam.us-east-1.amazonaws.com"
    for host, path, sni, extra in [
        (other, "/", name, {}), (name, "/_ministack/reset", name, {}), (name, "/", other, {}),
        (name, "/", name, {"x-amz-target": "DynamoDB_20120810.ListTables"}),
        (name, "/", name, {"authorization": "AWS4-HMAC-SHA256 Credential=test/20260101/us-east-1/iam/aws4_request"}),
    ]:
        response = asyncio.run(_route(ep, "POST", path, {"host":host, **extra}, b"{}", {}, "id", path, "", sni))
        assert response[0] == 403


def test_alias_and_instance_names(vpc):
    ec2._instances["i-one"] = dict(VpcId=vpc, PrivateIpAddress="172.31.2.9")
    route53._zones["z"] = dict(id="z", name="test.", private=True, vpcs=[dict(VPCId=vpc, VPCRegion="us-east-1")])
    route53._records["z"] = [dict(Name="db.test.", Type="A", AliasTarget={"DNSName": "ip-172-31-2-9.ec2.internal."})]
    assert query(vpc, "db.test").endswith(bytes([172, 31, 2, 9]))
    rule(vpc, ["*.ec2.internal"], BlockResponse="NXDOMAIN")
    assert query(vpc, "db.test")[3] & 15 == 3


def test_small_regional_certificate(vpc, monkeypatch, tmp_path):
    import ssl
    from pathlib import Path

    from ministack.core import tls
    monkeypatch.setattr(tls, "private_tls_dir", lambda: str(tmp_path))
    monkeypatch.setenv("MINISTACK_REGION", "eu-west-2")
    monkeypatch.setenv("MINISTACK_VPC_TLS_REGIONS", "us-west-2")
    cert, key = tls.resolve_tls_material()
    assert len(ssl.PEM_cert_to_DER_cert(Path(cert).read_text())) < 12000
    assert tls._cert_names(cert, endpoints.certificate_names(["eu-west-2", "us-west-2"]))
    monkeypatch.delenv("MINISTACK_VPC_TLS_REGIONS")
    cert, key = tls.resolve_tls_material()
    assert not tls._cert_names(cert, ["logs.us-west-2.amazonaws.com"])
    monkeypatch.setenv("MINISTACK_SSL_CERT", cert)
    monkeypatch.setenv("MINISTACK_SSL_KEY", key)
    monkeypatch.setenv("MINISTACK_REGION", "us-west-1")
    original = Path(cert).read_bytes()
    assert tls.resolve_tls_material() == (cert, key)
    assert Path(cert).read_bytes() == original


def test_uncovered_region(vpc, monkeypatch):
    from ministack.core.vpc_relay import Relay
    monkeypatch.setenv("MINISTACK_REGION", "eu-west-1")
    with pytest.raises(RuntimeError, match="us-east-1.*MINISTACK_VPC_TLS_REGIONS"):
        Relay(None, "10.0.0.2")


def policy(action, resource="*", **conditions):
    return {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": action,
                           "Resource": resource, "Condition": {"StringEquals": conditions} if conditions else {}}]}


def request(vpc, service, host, path, doc=None, method="GET", headers=None, eid="vpce-a"):
    import asyncio

    from ministack.core.vpc_gateway import dispatch
    ep = dict(VpcId=vpc, VpcEndpointId=eid, ServiceName="com.amazonaws.us-east-1." + service,
              PolicyDocument=doc)
    path, _, query = path.partition("?")
    scope = dict(type="http", method=method, path=path, raw_path=path.encode(), query_string=query.encode(),
                 headers=[(k.encode(), v.encode()) for k, v in {"host": host, **(headers or {})}.items()])
    messages = []

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(message):
        messages.append(message)

    asyncio.run(dispatch(scope, receive, send, lambda: True, {}, {"PrivateIpAddress": "10.0.0.7"}, ep, host))
    return messages[0]["status"], messages[-1]["body"]


@pytest.mark.auth_contract
@pytest.mark.parametrize("endpoint_policy", [True, False])
def test_private_rest_endpoint(vpc, endpoint_policy):
    import json

    from ministack.core.responses import get_account_id
    from ministack.services import apigateway_v1 as api
    resource = policy("execute-api:Invoke", "execute-api:/*", **{"aws:SourceVpce": "vpce-a"})
    api_id = json.loads(api._create_rest_api(dict(name="test", endpointConfiguration={"types": ["PRIVATE"]},
                                                 policy=json.dumps(resource)))[2])["id"]
    root = next(iter(api._resources[api_id]))
    api._put_method(api_id, root, "GET", {"authorizationType": "NONE"})
    api._put_integration(api_id, root, "GET", {"type": "MOCK"})
    api._create_deployment(api_id, {"stageName": "prod"})
    arn = f"arn:aws:execute-api:us-east-1:{get_account_id()}:{api_id}/prod/GET/"
    doc = policy("execute-api:Invoke", arn, **{"aws:PrincipalAccount": "anonymous"}) if endpoint_policy else None
    args = (vpc, "execute-api", api_id + ".execute-api.us-east-1.amazonaws.com", "/prod/")
    assert request(*args, doc)[0] == 200
    assert request(*args, doc, eid="vpce-b")[0] == 403
    resource = policy("execute-api:Invoke", "execute-api:/*")
    resource["Statement"].append(dict(Effect="Deny", Action="execute-api:Invoke", Resource="execute-api:/*",
                                      Principal="*", Condition={"StringNotEquals": {"aws:SourceVpce": "vpce-a"}}))
    api._rest_apis[api_id]["policy"] = json.dumps(resource)
    assert request(*args, doc, headers={"authorization": "Bearer example"})[0] == 200
    assert request(*args, doc, eid="vpce-b")[0] == 403
    assert request(*args, policy("execute-api:Invoke", arn + "other"))[0] == 403
    api._rest_apis[api_id]["policy"] = None
    assert request(*args)[0] == 403


@pytest.mark.auth_contract
def test_registry_policy(vpc):
    import time

    from ministack.core.responses import get_account_id
    from ministack.services import ecr
    ecr._create_repository({"repositoryName": "team/app"})
    digest = ecr._content_digest(b"test")
    ecr._layer_blobs["team/app"] = {digest: b"test"}
    args = (vpc, "ecr.dkr", f"{get_account_id()}.dkr.ecr.us-east-1.amazonaws.com")
    path = "/v2/team/app/blobs/" + digest
    ecr._endpoint_tokens["registry-policy"] = get_account_id(), time.time() + 60

    def call(path, doc, method="GET"):
        return request(*args, path, doc, method, {"authorization": "Basic registry-policy"})

    doc = policy("ecr:GetDownloadUrlForLayer", ecr._repo_arn("team/app"))
    assert call(path, doc) == (200, b"test")
    assert call(path, doc, "HEAD")[0] == 403
    assert call(path, policy("ecr:BatchCheckLayerAvailability"), "HEAD")[0] == 200
    assert call("/v2/team/app/blobs/uploads/", doc, "POST")[0] == 403
    assert call("/v2/team/app/blobs/uploads/", policy("ecr:InitiateLayerUpload"), "POST")[0] == 202
    assert call("/v2/team/app/manifests/tag", policy("ecr:BatchGetImage"))[0] == 404
    assert call("/v2/unknown", policy("*"))[0] == 403
    # The version check every Docker client sends first names no repository.
    assert call("/v2/", doc)[0] != 403
    assert call("/v2/", doc, "PUT")[0] == 403


IMPORT, CREATE = "ecr:BatchImportUpstreamImage", "ecr:CreateRepository"


@pytest.fixture(params=[False, True], ids=["auth-off", "auth-on"])
def auth_mode(monkeypatch, request):
    monkeypatch.setattr("ministack.app.AUTH", request.param)


@pytest.fixture
def cache(vpc, monkeypatch, auth_mode):
    """A pull-through cache whose upstream records what it is asked for, reached through an ECR endpoint."""
    import json
    import time
    from types import SimpleNamespace

    from ministack.core.responses import get_account_id
    from ministack.services import ecr, iam, sts
    account = get_account_id()
    assert ecr._create_pull_through_cache_rule(
        {"ecrRepositoryPrefix": "hub", "upstreamRegistryUrl": "public.ecr.aws"})[0] == 200
    image = b'{"schemaVersion": 2}'
    digest = ecr._content_digest(image)
    index = json.dumps({"schemaVersion": 2, "manifests": [{"digest": digest}]}).encode()
    pulled = []

    def pull(client, ref):
        pulled.append(ref)
        return SimpleNamespace(save=lambda: ref)

    monkeypatch.setattr(ecr, "_ptc_docker", lambda: object())
    monkeypatch.setattr(ecr, "_ptc_daemon_image", pull)
    monkeypatch.setattr(ecr, "_ptc_saved_blobs", lambda ref: (
        image, "application/vnd.docker.distribution.manifest.v2+json", {}, {}))

    def role(*actions, deny=(), boundary=None, session=None, resource=f"arn:aws:ecr:us-east-1:{account}:repository/hub/*"):
        name = "role-" + uuid.uuid4().hex
        statements = [{"Effect": "Allow", "Action": ["ecr:BatchGetImage", *actions], "Resource": resource}]
        if deny:
            statements.append({"Effect": "Deny", "Action": list(deny), "Resource": "*"})
        iam._roles[name] = {"RoleName": name, "InlinePolicies": {"p": json.dumps({"Statement": statements})},
                            "AttachedPolicies": []}
        if boundary:
            arn = f"arn:aws:iam::{account}:policy/{name}"
            document = json.dumps({"Statement": [{"Effect": "Allow", "Action": boundary, "Resource": "*"}]})
            monkeypatch.setattr("ministack.core.iam_evaluator._resolve_managed_policy_document",
                                lambda policy_arn, _: document)
            iam._roles[name]["PermissionsBoundary"] = arn
        record = {"Arn": f"arn:aws:sts::{account}:assumed-role/{name}/s", "UserId": name + ":s",
                  "SecretAccessKey": "secret", "SessionToken": "token", "Expiration": time.time() + 60}
        if session:
            record["SessionPolicies"] = {"Policy": json.dumps(
                {"Statement": [{"Effect": "Allow", "Action": session, "Resource": "*"}]})}
        key = "ASIA" + uuid.uuid4().hex[:16].upper()
        sts.register_session(key, record)
        return login(key)

    def login(key, ttl=60):
        token = uuid.uuid4().hex
        ecr._endpoint_tokens[token] = key, time.time() + ttl
        return {"authorization": "Basic " + token}

    def get(headers, ref="latest", repo="hub/new", doc=policy("*"), method="GET"):
        host = f"{account}.dkr.ecr.us-east-1.amazonaws.com"
        return request(vpc, "ecr.dkr", host, f"/v2/{repo}/manifests/{ref}", doc, method, headers)

    def hold(repo="hub/held"):
        ecr._create_repository({"repositoryName": repo})
        ecr._manifest_blobs[repo] = {ecr._content_digest(index): index}

    return SimpleNamespace(role=role, login=login, get=get, hold=hold, pulled=pulled, image=image, digest=digest,
                           index=index, account=account, ecr=ecr)


def test_a_role_allowed_to_import_fills_the_cache(cache):
    # Seen on AWS: a build with no route out pulled an uncached image through its endpoint, and ECR created the repository.
    build = cache.role(IMPORT, CREATE)
    assert cache.get(build) == (200, cache.image)
    assert cache.pulled == ["public.ecr.aws/new:latest"]
    cache.hold()
    assert cache.get(build, cache.digest, "hub/held") == (200, cache.image)
    assert cache.pulled[1:] == ["public.ecr.aws/held@" + cache.digest]
    # ecr:CreateRepository is for a repository the cache does not have yet.
    assert cache.get(cache.role(IMPORT), "other", "hub/held") == (200, cache.image)
    assert cache.pulled[2:] == ["public.ecr.aws/held:other"]
    # What the cache holds needs no import.
    assert cache.get(cache.role(), repo="hub/new") == (200, cache.image)
    assert len(cache.pulled) == 3


def refused_logins(cache):
    yield "read only", cache.role()
    yield "denied", cache.role(IMPORT, CREATE, deny=[IMPORT])
    yield "session policy", cache.role(IMPORT, CREATE, session=["ecr:BatchGetImage"])
    yield "another repository", cache.role(IMPORT, CREATE, resource="arn:aws:ecr:*:*:repository/hub/other")
    yield "no token", {}
    yield "expired token", cache.login(cache.account, ttl=-1)
    yield "unknown key", cache.login("ASIAUNKNOWNUNKNOWN00")
    yield "account root", cache.login(cache.account)
    yield "default key", cache.login("test")
    yield "another account", cache.login("111122223333")
    key, _ = cache.ecr._endpoint_tokens[cache.role(IMPORT, CREATE)["authorization"].split()[1]]
    yield "a key but no token", {
        "authorization": f"AWS4-HMAC-SHA256 Credential={key}/20260101/us-east-1/ecr/aws4_request"}
    yield "boundary", cache.role(IMPORT, CREATE, boundary=["ecr:BatchGetImage"])


def test_other_callers_send_nothing_upstream(cache):
    cache.hold()
    for case, headers in refused_logins(cache):
        for method in ("GET", "HEAD"):
            for ref, repo in (("secret", "hub/data"), ("secret", "hub/held"), (cache.digest, "hub/held")):
                assert cache.get(headers, ref, repo, method=method)[0] in (401, 403, 404), (case, method, ref, repo)
                assert cache.pulled == [], (case, method, ref, repo)
    assert "hub/data" not in cache.ecr._repositories
    # What the cache holds is still served.
    held = cache.ecr._content_digest(cache.index)
    assert cache.get(cache.role(), held, "hub/held") == (200, cache.index)


def test_import_without_create_cannot_start_a_repository(cache):
    assert cache.get(cache.role(IMPORT), "secret")[0] == 404
    assert cache.get(cache.role(CREATE), "secret")[0] == 404
    assert cache.pulled == []


def test_endpoint_policy_limits_the_import(cache):
    build = cache.role(IMPORT, CREATE)
    cache.hold()
    for actions in (["ecr:BatchGetImage"], ["ecr:BatchGetImage", IMPORT], ["ecr:BatchGetImage", CREATE]):
        assert cache.get(build, "secret", doc=policy(actions))[0] == 404
    assert cache.get(build, cache.digest, "hub/held", policy("ecr:BatchGetImage"))[0] == 404
    assert cache.pulled == []
    assert cache.get(build, doc=policy(["ecr:BatchGetImage", IMPORT, CREATE]))[0] == 200


def test_registry_and_repository_policies_on_the_import(cache):
    import json
    ecr = cache.ecr
    build, reader = cache.role(IMPORT, CREATE), cache.role()
    cache.hold()
    deny = json.dumps({"Statement": [{"Effect": "Deny", "Principal": "*", "Action": IMPORT, "Resource": "*"}]})
    ecr._registry_policies[ecr._REGISTRY_POLICY_KEY] = deny
    assert cache.get(build, "secret")[0] == 404
    # An Allow in the registry policy alone is not honoured.
    ecr._registry_policies[ecr._REGISTRY_POLICY_KEY] = json.dumps(policy([IMPORT, CREATE]))
    assert cache.get(reader, "secret")[0] == 404
    ecr._repo_policies["hub/held"] = deny
    assert cache.get(build, "secret", "hub/held")[0] == 404
    assert cache.pulled == []


def test_a_pull_from_outside_the_vpc_is_unchanged(cache):
    import asyncio
    headers = {"authorization": "Basic other", "host": f"{cache.account}.dkr.ecr.us-east-1.amazonaws.com"}
    reply = asyncio.run(cache.ecr.handle_registry_request("GET", "/v2/hub/new/manifests/latest", headers, b"", {}))
    assert (reply[0], reply[2]) == (200, cache.image)


@pytest.mark.auth_contract
def test_s3_endpoint_principals(vpc, auth_enabled):
    import asyncio
    import json

    import boto3
    from botocore.config import Config

    from ministack.core.responses import get_account_id
    from ministack.services import s3
    account = get_account_id()
    name = "vpce-" + account
    path = "/" + name + "/file"
    host = "s3.us-east-1.amazonaws.com"
    for target in ("/" + name, path):
        assert asyncio.run(s3.handle_request("PUT", target, {}, b"" if target != path else b"ok", {}, internal=True))[0] == 200
    args = (vpc, "s3", host)
    def allowed(principal):
        return policy("s3:GetObject", "arn:aws:s3:::" + name + "/file",
                      **{"aws:PrincipalAccount": principal, "aws:ResourceAccount": account})
    assert request(*args, path, allowed("anonymous"))[0] == (403 if auth_enabled else 200)
    s3._buckets[name].pop("_public_access_block", None)
    s3._bucket_policies[name] = json.dumps(policy("s3:GetObject", "arn:aws:s3:::" + name + "/*"))
    assert request(*args, path, allowed("anonymous")) == (200, b"ok")
    assert request(vpc, "s3", name + "." + host, "/file", allowed("anonymous")) == (200, b"ok")
    assert request(*args, path, allowed(account))[0] == 403
    assert request(*args, path, policy("*", **{"aws:PrincipalServiceName": "ecs.amazonaws.com"}),
                   headers={"aws:principalservicename": "ecs.amazonaws.com"})[0] == 403
    client = boto3.client("s3", endpoint_url="https://" + host, region_name="us-east-1",
                          aws_access_key_id=account, aws_secret_access_key="test", config=Config(signature_version="s3v4"))
    url = client.generate_presigned_url("get_object", Params={"Bucket": name, "Key": "file"})
    assert request(*args, url.split(host)[1], allowed(account)) == (200, b"ok")
    assert request(*args, url.split(host)[1], allowed("anonymous"))[0] == 403


@pytest.mark.auth_contract
def test_codeartifact_endpoints(vpc):
    import json

    from ministack.core.responses import get_account_id
    from ministack.services import codeartifact as ca
    account = get_account_id()
    ca.create_domain("demo")
    ca.create_repository("demo", "tools")
    api = "codeartifact.us-east-1.amazonaws.com"
    repo = f"demo-{account}.d." + api
    for service, host in [("codeartifact.api", api), ("codeartifact.repositories", repo)]:
        endpoints.install(dict(VpcEndpointId="vpce-" + service.split(".")[1], VpcId=vpc, VpcEndpointType="Interface",
                               SubnetIds=[ec2._DEFAULT_SUBNET_ID], PrivateDnsEnabled=True,
                               ServiceName="com.amazonaws.us-east-1." + service))
        assert query(vpc, host)[7] == 1
    control = (vpc, "codeartifact.api", api)
    packages = (vpc, "codeartifact.repositories", repo)
    auth = {"authorization": f"AWS4-HMAC-SHA256 Credential={account}/20260101/us-east-1/codeartifact/aws4_request"}
    path = "/v1/repository/endpoint?domain=demo&repository=tools&format=pypi"
    arn = ca._repository_arn("demo", "tools")
    status, data = request(*control, path, policy("codeartifact:GetRepositoryEndpoint", arn), headers=auth)
    assert status == 200
    assert json.loads(data)["repositoryEndpoint"] == f"https://{repo}/pypi/tools/"
    token = "/v1/authorization-token?domain=demo"
    actions = ["codeartifact:GetAuthorizationToken", "sts:GetServiceBearerToken"]
    assert request(*control, token, policy(actions[0]), "POST", auth)[0] == 403
    status, data = request(*control, token, policy(actions), "POST", auth)
    assert status == 200
    bearer = {"authorization": "Bearer " + json.loads(data)["authorizationToken"]}
    read = policy("codeartifact:ReadFromRepository", arn, **{"aws:PrincipalAccount": account})
    assert request(*packages, "/npm/tools/-/ping", read, headers=bearer)[0] == 200
    assert request(*packages, "/pypi/tools/simple/", read, headers=bearer)[0] == 404
    assert request(*packages, "/pypi/tools/simple/absent/", read, headers=bearer)[0] == 404
    assert request(*packages, "/pypi/other/simple/", read, headers=bearer)[0] == 403
    assert request(*packages, "/pypi/tools/simple/", read)[0] == 401
    assert request(*packages, "/pypi/tools/simple/", policy(actions), headers=bearer)[0] == 403
    assert request(*control, "/pypi/tools/simple/")[0] == 403
    assert request(*packages, path)[0] == 403


def test_codeartifact_catalog(vpc):
    details = ec2._describe_vpc_endpoint_services({})[2]
    for suffix, label in [("api", "codeartifact"), ("repositories", "*.d.codeartifact")]:
        assert f"com.amazonaws.us-east-1.codeartifact.{suffix}".encode() in details
        assert f"<privateDnsName>{label}.us-east-1.amazonaws.com</privateDnsName>".encode() in details


@pytest.mark.auth_contract
def test_ecr_token_principal(vpc):
    import json

    from ministack.core.responses import get_account_id
    account = get_account_id()
    headers = {"authorization": f"AWS4-HMAC-SHA256 Credential={account}/20260101/us-east-1/ecr/aws4_request",
               "x-amz-target": "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken",
               "content-type": "application/x-amz-json-1.1"}
    status, data = request(vpc, "ecr.api", "api.ecr.us-east-1.amazonaws.com", "/",
                           policy("ecr:GetAuthorizationToken"), "POST", headers)
    assert status == 200
    token = json.loads(data)["authorizationData"][0]["authorizationToken"]
    args = (vpc, "ecr.dkr", f"{account}.dkr.ecr.us-east-1.amazonaws.com", "/v2/team/app/manifests/tag")
    doc = policy("ecr:BatchGetImage", **{"aws:PrincipalAccount": account})
    assert request(*args, doc, headers={"authorization": "Basic " + token})[0] == 404
    assert request(*args, doc, headers={"authorization": "Basic invalid"})[0] == 401


@pytest.mark.auth_contract
def test_unknown_resource_and_explicit_deny(vpc):
    args = (vpc, "logs", "logs.us-east-1.amazonaws.com", "/")
    target = {"x-amz-target": "Logs_20140328.PutLogEvents"}
    assert request(*args, policy("*"), "POST", target)[0] == 403
    doc = policy("*")
    doc["Statement"].append(dict(Effect="Deny", Principal="*", Action="logs:DescribeLogGroups", Resource="*"))
    target["x-amz-target"] = "Logs_20140328.DescribeLogGroups"
    assert request(*args, doc, "POST", target)[0] == 403
    assert request(vpc, "ec2", "ec2.us-east-1.amazonaws.com", "/?Action=DescribeUnknown", policy("*"))[0] == 403


def test_json_request_has_one_meaning(vpc):
    from ministack.core.vpc_gateway import _json_request
    headers = {"x-amz-target": "Logs_20140328.FilterLogEvents", "content-type": "application/x-amz-json-1.1"}
    assert _json_request(headers, b'{"logGroupName": "a"}')
    assert not _json_request(headers, b"logGroupName=a") and not _json_request(headers, b"[]")
    assert not _json_request({**headers, "content-type": "text/plain"}, b"{}")
    args = (vpc, "logs", "logs.us-east-1.amazonaws.com")
    assert request(*args, "/?Action=DescribeLogGroups", None, "POST", headers)[0] == 403
    assert request(vpc, "s3", "s3.us-east-1.amazonaws.com", "/b?prefix=a&prefix=b")[0] == 403


def test_json_policy_checks_what_the_handler_reads(vpc):
    import json

    from ministack.core import iam_evaluator
    from ministack.core.responses import get_account_id
    from ministack.core.vpc_gateway import _json_request, _json_resource, service_allowed
    logs = f"arn:aws:logs:us-east-1:{get_account_id()}:log-group:"
    ecr = f"arn:aws:ecr:us-east-1:{get_account_id()}:repository/"
    for service, operation, data, expected in [
        ("logs", "PutLogEvents", {"logGroupName": "/a", "logStreamName": "s"}, logs + "/a:log-stream:s"),
        ("logs", "DescribeLogStreams", {"logGroupName": "/a"}, logs + "/a"),
        ("logs", "DescribeLogGroups", {}, "*"),
        ("ecr", "BatchGetImage", {"repositoryName": "team/app"}, ecr + "team/app"),
        ("logs", "PutLogEvents", {"logGroupName": "/a"}, None),
        ("logs", "GetLogEvents", {"logGroupName": "/a", "logStreamName": ["s"]}, None),
        ("logs", "FilterLogEvents", {"logGroupName": "/a", "logGroupIdentifier": "/b"}, None),
        ("logs", "StartQuery", {"logGroupName": "/a", "logGroupNames": ["/b"]}, None),
        ("logs", "PutResourcePolicy", {"logGroupName": "/a", "resourceArn": logs + "/b"}, None),
        ("ecr", "TagResource", {"repositoryName": "a", "resourceArn": ecr + "b"}, None),
        ("ecr", "DescribeRepositories", {"repositoryName": "a", "repositoryNames": ["b"]}, None),
    ]:
        assert _json_resource(service, operation, json.dumps(data).encode()) == expected, operation
    doc = policy("logs:PutLogEvents", logs + "/a:log-stream:*")
    token = iam_evaluator.request_endpoint.set({"PolicyDocument": doc})
    try:
        headers = {"x-amz-target": "Logs_20140328.PutLogEvents", "content-type": "application/x-amz-json-1.1"}
        for group, allowed in (("/a", True), ("/b", False)):
            body = json.dumps({"logGroupName": group, "logStreamName": "s"}).encode()
            assert _json_request(headers, body)
            assert service_allowed("logs", "POST", "/", headers, body, {}) == allowed
    finally:
        iam_evaluator.request_endpoint.reset(token)


@pytest.mark.parametrize("service", ["ec2", "sts", "sqs", "sns", "monitoring", "iam"])
def test_other_services_are_not_served(vpc, service):
    assert request(vpc, service, f"{service}.us-east-1.amazonaws.com", "/?Action=GetCallerIdentity")[0] == 403


def test_signed_region_is_the_endpoints_own(vpc):
    from ministack.core.vpc_gateway import _in_region

    def signed(region):
        return {"authorization": f"AWS4-HMAC-SHA256 Credential=test/20260101/{region}/s3/aws4_request, SignedHeaders=host"}
    assert _in_region({}, {}) and _in_region(signed("us-east-1"), {})
    assert not _in_region(signed("eu-west-1"), {})
    assert not _in_region({"authorization": "AWS4-HMAC-SHA256 Credential=broken"}, {})
    assert not _in_region({}, {"X-Amz-Credential": ["test/20260101/eu-west-1/s3/aws4_request"]})
    host = "s3.us-east-1.amazonaws.com"
    assert request(vpc, "s3", host, "/", headers=signed("eu-west-1"))[0] == 403


def test_access_point_needs_both_resources(vpc, monkeypatch):
    from ministack.core.vpc_gateway import allows
    from ministack.services import s3
    arn = "arn:aws:s3:us-east-1:111111111111:accesspoint/ap"
    monkeypatch.setattr(s3, "access_point_for_alias", lambda alias, foreign=False: (
        arn, "data", {"s3:DataAccessPointAccount": "111111111111"}) if alias == "ap-s3alias" else None)
    checks = [("s3:GetObject", "arn:aws:s3:::ap-s3alias/key")]
    bucket, point = "arn:aws:s3:::data/*", arn + "/object/*"
    assert allows(policy("s3:GetObject", [bucket, point]), "", checks)
    for only in (bucket, point, "arn:aws:s3:::ap-s3alias/*"):
        assert not allows(policy("s3:GetObject", only), "", checks)


@pytest.mark.auth_contract
def test_registry_needs_a_login(vpc):
    from ministack.core.responses import get_account_id
    args = (vpc, "ecr.dkr", f"{get_account_id()}.dkr.ecr.us-east-1.amazonaws.com")
    manifest = "/v2/team/app/manifests/tag"
    # A private registry serves nobody without a login, and Docker sends its saved one only after a 401.
    assert request(*args, "/v2/")[0] == 401
    assert request(*args, manifest)[0] == 401
    needs_account = policy("ecr:BatchGetImage", **{"aws:PrincipalAccount": get_account_id()})
    assert request(*args, manifest, needs_account)[0] == 401


@pytest.mark.parametrize("message", [{"body": b"x"}, {"body": b"", "more_body": True}])
def test_metadata_request_has_no_body(message):
    """HTTP/2 can send a body without a Content-Length. Only the first part is read."""
    import asyncio

    from ministack.core.vpc_gateway import dispatch
    reads, sent = [], []

    async def receive():
        reads.append(1)
        return {"type": "http.request", **message}

    async def send(event):
        sent.append(event)

    scope = dict(type="http", http_version="2", method="PUT", path="/", raw_path=b"/", query_string=b"", headers=[])
    asyncio.run(dispatch(scope, receive, send, lambda: True, {}, {"PrivateIpAddress": "10.0.0.7"}, None))
    assert sent[0]["status"] == 403 and len(reads) == 1
