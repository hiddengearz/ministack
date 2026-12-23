import json
import re
import time
import uuid
from urllib.parse import quote

import boto3
import pytest
from botocore.exceptions import ClientError
from conftest import ENDPOINT

ACCOUNT = "000000000000"


def _name(prefix="ca"):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


@pytest.fixture
def domain(codeartifact):
    name = _name("dom")
    codeartifact.create_domain(domain=name)
    yield name
    for repo in codeartifact.list_repositories_in_domain(domain=name)["repositories"]:
        codeartifact.delete_repository(domain=name, repository=repo["name"])
    codeartifact.delete_domain(domain=name)


def _code(exc):
    return exc.value.response["Error"]["Code"]


def test_create_domain_returns_description(codeartifact):
    name = _name("dom")
    try:
        d = codeartifact.create_domain(domain=name, tags=[{"key": "k", "value": "v"}])["domain"]
        assert d["name"] == name
        assert d["owner"] == ACCOUNT
        assert d["arn"] == f"arn:aws:codeartifact:us-east-1:{ACCOUNT}:domain/{name}"
        assert d["status"] == "Active"
        assert d["repositoryCount"] == 0
        assert d["assetSizeBytes"] == 0
        assert re.fullmatch(rf"arn:aws:kms:us-east-1:{ACCOUNT}:key/[0-9a-f-]{{36}}", d["encryptionKey"])
        assert d["createdTime"]
        assert codeartifact.describe_domain(domain=name)["domain"] == d
        tags = codeartifact.list_tags_for_resource(resourceArn=d["arn"])["tags"]
        assert tags == [{"key": "k", "value": "v"}]
    finally:
        codeartifact.delete_domain(domain=name)


def test_default_encryption_key_is_one_shared_key_per_account_and_region(codeartifact, domain):
    """Measured on AWS: every domain without an EncryptionKey reports the same AWS managed key ARN."""
    other = _name("dom")
    codeartifact.create_domain(domain=other)
    try:
        key = codeartifact.describe_domain(domain=domain)["domain"]["encryptionKey"]
        assert codeartifact.describe_domain(domain=other)["domain"]["encryptionKey"] == key
        assert [d["encryptionKey"] for d in codeartifact.list_domains()["domains"]
                if d["name"] in (domain, other)] == [key, key]
    finally:
        codeartifact.delete_domain(domain=other)
    # Another region and another account have their own key.
    for region, access_key in (("eu-west-1", "test"), ("us-east-1", "111111111111")):
        client = boto3.client("codeartifact", endpoint_url=ENDPOINT, region_name=region,
                              aws_access_key_id=access_key, aws_secret_access_key="test")
        name = _name("dom")
        created = client.create_domain(domain=name)["domain"]
        try:
            assert created["encryptionKey"] != key
            assert created["encryptionKey"].split(":")[3:5] == [region, created["owner"]]
        finally:
            client.delete_domain(domain=name)


def test_describe_domain_has_no_s3_bucket_arn(codeartifact, domain):
    # AWS returns the service-owned asset bucket's ARN; no such bucket exists here, so it is left out.
    assert "s3BucketArn" not in codeartifact.describe_domain(domain=domain)["domain"]


def test_create_domain_keeps_a_given_encryption_key(codeartifact):
    name = _name("dom")
    key = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/{uuid.uuid4()}"
    try:
        assert codeartifact.create_domain(domain=name, encryptionKey=key)["domain"]["encryptionKey"] == key
    finally:
        codeartifact.delete_domain(domain=name)


def test_create_domain_twice_is_a_conflict(codeartifact, domain):
    with pytest.raises(ClientError) as exc:
        codeartifact.create_domain(domain=domain)
    assert _code(exc) == "ConflictException"
    assert exc.value.response["ResponseMetadata"]["HTTPStatusCode"] == 409


def test_domain_name_pattern_is_validated(codeartifact):
    with pytest.raises(ClientError) as exc:
        codeartifact.create_domain(domain="Bad_Name")
    assert _code(exc) == "ValidationException"
    assert exc.value.response["ResponseMetadata"]["HTTPStatusCode"] == 400


def test_describe_missing_domain_is_not_found(codeartifact):
    with pytest.raises(ClientError) as exc:
        codeartifact.describe_domain(domain=_name("nope"))
    assert _code(exc) == "ResourceNotFoundException"
    assert exc.value.response["ResponseMetadata"]["HTTPStatusCode"] == 404


def test_list_domains_pages(codeartifact):
    names = sorted(_name("pg") for _ in range(3))
    for n in names:
        codeartifact.create_domain(domain=n)
    try:
        seen, token = [], None
        while True:
            kwargs = {"maxResults": 1, **({"nextToken": token} if token else {})}
            page = codeartifact.list_domains(**kwargs)
            assert len(page["domains"]) <= 1
            seen += [d["name"] for d in page["domains"]]
            token = page.get("nextToken")
            if not token:
                break
        assert set(names) <= set(seen)
        assert seen == sorted(seen)
    finally:
        for n in names:
            codeartifact.delete_domain(domain=n)


def test_delete_domain_with_repository_is_a_conflict(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="r1")
    with pytest.raises(ClientError) as exc:
        codeartifact.delete_domain(domain=domain)
    assert _code(exc) == "ConflictException"
    assert exc.value.response["Error"]["Message"] == "Domain must contain 0 repositories before deletion"


def test_delete_domain_returns_it_deleted_and_removes_it(codeartifact):
    name = _name("dom")
    codeartifact.create_domain(domain=name)
    deleted = codeartifact.delete_domain(domain=name)["domain"]
    assert deleted["name"] == name and deleted["status"] == "Deleted"
    with pytest.raises(ClientError) as exc:
        codeartifact.describe_domain(domain=name)
    assert _code(exc) == "ResourceNotFoundException"


def test_delete_missing_domain_is_not_found(codeartifact):
    with pytest.raises(ClientError) as exc:
        codeartifact.delete_domain(domain=_name("nope"))
    assert _code(exc) == "ResourceNotFoundException"


def test_create_and_describe_repository(codeartifact, domain):
    r = codeartifact.create_repository(domain=domain, repository="npm-store", description="d",
                                       tags=[{"key": "a", "value": "b"}])["repository"]
    assert r["name"] == "npm-store"
    assert r["domainName"] == domain
    assert r["domainOwner"] == ACCOUNT
    assert r["administratorAccount"] == ACCOUNT
    assert r["description"] == "d"
    assert r["arn"] == f"arn:aws:codeartifact:us-east-1:{ACCOUNT}:repository/{domain}/npm-store"
    assert r["upstreams"] == [] and r["externalConnections"] == []
    assert codeartifact.describe_repository(domain=domain, repository="npm-store")["repository"] == r
    assert codeartifact.describe_domain(domain=domain)["domain"]["repositoryCount"] == 1
    assert codeartifact.list_tags_for_resource(resourceArn=r["arn"])["tags"] == [{"key": "a", "value": "b"}]


def test_create_repository_in_missing_domain_is_not_found(codeartifact):
    with pytest.raises(ClientError) as exc:
        codeartifact.create_repository(domain=_name("nope"), repository="r1")
    assert _code(exc) == "ResourceNotFoundException"


def test_create_repository_twice_is_a_conflict(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="r1")
    with pytest.raises(ClientError) as exc:
        codeartifact.create_repository(domain=domain, repository="r1")
    assert _code(exc) == "ConflictException"


def test_repository_with_upstream(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="up")
    r = codeartifact.create_repository(domain=domain, repository="down", upstreams=[{"repositoryName": "up"}])["repository"]
    assert r["upstreams"] == [{"repositoryName": "up"}]


def test_repository_with_missing_upstream_is_not_found(codeartifact, domain):
    with pytest.raises(ClientError) as exc:
        codeartifact.create_repository(domain=domain, repository="down", upstreams=[{"repositoryName": "ghost"}])
    assert _code(exc) == "ResourceNotFoundException"


def test_update_repository_changes_description_and_upstreams(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="up")
    codeartifact.create_repository(domain=domain, repository="r1", description="old")
    r = codeartifact.update_repository(domain=domain, repository="r1", description="new",
                                       upstreams=[{"repositoryName": "up"}])["repository"]
    assert r["description"] == "new" and r["upstreams"] == [{"repositoryName": "up"}]
    # An omitted upstreams list leaves them as they are; an empty one clears them.
    r = codeartifact.update_repository(domain=domain, repository="r1", description="newer")["repository"]
    assert r["upstreams"] == [{"repositoryName": "up"}]
    r = codeartifact.update_repository(domain=domain, repository="r1", upstreams=[])["repository"]
    assert r["upstreams"] == [] and r["description"] == "newer"


def test_update_missing_repository_is_not_found(codeartifact, domain):
    with pytest.raises(ClientError) as exc:
        codeartifact.update_repository(domain=domain, repository="ghost", description="x")
    assert _code(exc) == "ResourceNotFoundException"


def test_external_connection_associate_and_disassociate(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="pub")
    r = codeartifact.associate_external_connection(
        domain=domain, repository="pub", externalConnection="public:npmjs")["repository"]
    assert r["externalConnections"] == [
        {"externalConnectionName": "public:npmjs", "packageFormat": "npm", "status": "AVAILABLE"}]
    r = codeartifact.disassociate_external_connection(
        domain=domain, repository="pub", externalConnection="public:npmjs")["repository"]
    assert r["externalConnections"] == []


def test_only_one_external_connection_per_repository(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="pub")
    codeartifact.associate_external_connection(domain=domain, repository="pub", externalConnection="public:npmjs")
    with pytest.raises(ClientError) as exc:
        codeartifact.associate_external_connection(domain=domain, repository="pub", externalConnection="public:pypi")
    assert _code(exc) == "ValidationException"
    assert exc.value.response["Error"]["Message"] == "ExternalConnections for repositories are currently limited to 1"
    repo = codeartifact.describe_repository(domain=domain, repository="pub")["repository"]
    assert [c["externalConnectionName"] for c in repo["externalConnections"]] == ["public:npmjs"]


def test_associating_the_same_external_connection_again_succeeds(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="pub")
    first = codeartifact.associate_external_connection(
        domain=domain, repository="pub", externalConnection="public:npmjs")["repository"]
    again = codeartifact.associate_external_connection(
        domain=domain, repository="pub", externalConnection="public:npmjs")["repository"]
    assert again == first
    assert [c["externalConnectionName"] for c in again["externalConnections"]] == ["public:npmjs"]


def test_unknown_external_connection_is_refused(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="pub")
    with pytest.raises(ClientError) as exc:
        codeartifact.associate_external_connection(domain=domain, repository="pub", externalConnection="public:nope")
    assert _code(exc) == "ResourceNotFoundException"


def test_disassociate_a_connection_not_present_is_not_found(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="pub")
    with pytest.raises(ClientError) as exc:
        codeartifact.disassociate_external_connection(domain=domain, repository="pub", externalConnection="public:npmjs")
    assert _code(exc) == "ResourceNotFoundException"


def test_list_repositories_and_in_domain(codeartifact, domain):
    other = _name("dom")
    codeartifact.create_domain(domain=other)
    try:
        for n in ("alpha", "beta"):
            codeartifact.create_repository(domain=domain, repository=n)
        codeartifact.create_repository(domain=other, repository="gamma")
        in_domain = codeartifact.list_repositories_in_domain(domain=domain)["repositories"]
        assert [r["name"] for r in in_domain] == ["alpha", "beta"]
        assert set(in_domain[0]) == {"name", "administratorAccount", "domainName", "domainOwner", "arn", "createdTime"}
        assert [r["name"] for r in codeartifact.list_repositories_in_domain(
            domain=domain, repositoryPrefix="be")["repositories"]] == ["beta"]
        everywhere = {(r["domainName"], r["name"]) for r in codeartifact.list_repositories()["repositories"]}
        assert {(domain, "alpha"), (domain, "beta"), (other, "gamma")} <= everywhere
        page = codeartifact.list_repositories_in_domain(domain=domain, maxResults=1)
        assert [r["name"] for r in page["repositories"]] == ["alpha"] and page["nextToken"]
        page = codeartifact.list_repositories_in_domain(domain=domain, maxResults=1, nextToken=page["nextToken"])
        assert [r["name"] for r in page["repositories"]] == ["beta"] and "nextToken" not in page
    finally:
        codeartifact.delete_repository(domain=other, repository="gamma")
        codeartifact.delete_domain(domain=other)


def test_delete_repository_returns_it_and_removes_it(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="r1")
    assert codeartifact.delete_repository(domain=domain, repository="r1")["repository"]["name"] == "r1"
    with pytest.raises(ClientError) as exc:
        codeartifact.describe_repository(domain=domain, repository="r1")
    assert _code(exc) == "ResourceNotFoundException"
    with pytest.raises(ClientError) as exc:
        codeartifact.delete_repository(domain=domain, repository="r1")
    assert _code(exc) == "ResourceNotFoundException"


def test_tag_untag_list(codeartifact, domain):
    arn = codeartifact.describe_domain(domain=domain)["domain"]["arn"]
    codeartifact.tag_resource(resourceArn=arn, tags=[{"key": "a", "value": "1"}, {"key": "b", "value": "2"}])
    codeartifact.tag_resource(resourceArn=arn, tags=[{"key": "a", "value": "3"}])
    tags = {t["key"]: t["value"] for t in codeartifact.list_tags_for_resource(resourceArn=arn)["tags"]}
    assert tags == {"a": "3", "b": "2"}
    codeartifact.untag_resource(resourceArn=arn, tagKeys=["a"])
    assert codeartifact.list_tags_for_resource(resourceArn=arn)["tags"] == [{"key": "b", "value": "2"}]


def test_tags_on_missing_resource_are_not_found(codeartifact):
    with pytest.raises(ClientError) as exc:
        codeartifact.list_tags_for_resource(
            resourceArn=f"arn:aws:codeartifact:us-east-1:{ACCOUNT}:domain/ghost-domain")
    assert _code(exc) == "ResourceNotFoundException"


def test_get_authorization_token(codeartifact, domain):
    before = time.time()
    r = codeartifact.get_authorization_token(domain=domain, domainOwner=ACCOUNT, durationSeconds=900)
    assert r["authorizationToken"]
    assert 890 <= r["expiration"].timestamp() - before <= 910
    # Without a duration the token lasts 12 hours.
    r = codeartifact.get_authorization_token(domain=domain)
    assert 43190 <= r["expiration"].timestamp() - before <= 43210


def test_get_authorization_token_for_missing_domain_is_not_found(codeartifact):
    with pytest.raises(ClientError) as exc:
        codeartifact.get_authorization_token(domain=_name("nope"))
    assert _code(exc) == "ResourceNotFoundException"


def test_get_authorization_token_duration_is_bounded(codeartifact, domain):
    with pytest.raises(ClientError) as exc:
        codeartifact.get_authorization_token(domain=domain, durationSeconds=60)
    assert _code(exc) == "ValidationException"


def test_domains_are_isolated_by_region(domain):
    other = boto3.client("codeartifact", endpoint_url=ENDPOINT, region_name="eu-west-1",
                         aws_access_key_id="test", aws_secret_access_key="test")
    with pytest.raises(ClientError) as exc:
        other.describe_domain(domain=domain)
    assert _code(exc) == "ResourceNotFoundException"


def test_domains_are_isolated_by_account(domain):
    other = boto3.client("codeartifact", endpoint_url=ENDPOINT, region_name="us-east-1",
                         aws_access_key_id="111111111111", aws_secret_access_key="test")
    with pytest.raises(ClientError) as exc:
        other.describe_domain(domain=domain)
    assert _code(exc) == "ResourceNotFoundException"
    assert other.create_domain(domain=domain)["domain"]["owner"] == "111111111111"
    other.delete_domain(domain=domain)


def test_state_of_every_tenant_survives_a_persistence_round_trip():
    from ministack.core.responses import set_request_account_id, set_request_region
    from ministack.services import codeartifact as service

    service.reset()
    try:
        for account, region in (("111111111111", "us-east-1"), ("222222222222", "eu-west-1")):
            set_request_account_id(account)
            set_request_region(region)
            service.create_domain("persisted")
            service.create_repository("persisted", "repo")
        state = service.get_state()
        service.reset()
        service.load_persisted_state(state)
        for account, region in (("111111111111", "us-east-1"), ("222222222222", "eu-west-1")):
            set_request_account_id(account)
            set_request_region(region)
            assert service.delete_repository("persisted", "repo")["domainOwner"] == account
            assert service.delete_domain("persisted")["owner"] == account
    finally:
        service.reset()
        set_request_account_id("test")
        set_request_region(None)


@pytest.mark.auth_contract
def test_repository_endpoint_permission(iam_user, auth_enabled, codeartifact, domain):
    repo = codeartifact.create_repository(domain=domain, repository="allowed")["repository"]
    codeartifact.create_repository(domain=domain, repository="other")
    client = iam_user(policy={"Statement": [{"Effect": "Allow", "Action": "codeartifact:GetRepositoryEndpoint",
                                             "Resource": repo["arn"]}]}).client("codeartifact")

    def endpoint(name):
        return client.get_repository_endpoint(domain=domain, repository=name, format="npm")["repositoryEndpoint"]

    assert endpoint("allowed") == f"https://{domain}-{ACCOUNT}.d.codeartifact.us-east-1.amazonaws.com/npm/allowed/"
    if auth_enabled:
        with pytest.raises(ClientError) as exc:
            endpoint("other")
        assert _code(exc) in ("AccessDeniedException", "AccessDenied")
    else:
        assert endpoint("other").endswith("/npm/other/")


@pytest.mark.auth_contract
def test_tag_resource_is_scoped_to_the_repository_arn(iam_user, auth_enabled, codeartifact, domain):
    for name in ("repo-a", "repo-b"):
        codeartifact.create_repository(domain=domain, repository=name)
    arn_a = codeartifact.describe_repository(domain=domain, repository="repo-a")["repository"]["arn"]
    arn_b = codeartifact.describe_repository(domain=domain, repository="repo-b")["repository"]["arn"]
    user = iam_user(policy={"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "codeartifact:TagResource", "Resource": arn_a}]})
    client = user.client("codeartifact")
    client.tag_resource(resourceArn=arn_a, tags=[{"key": "k", "value": "v"}])
    if auth_enabled:
        with pytest.raises(ClientError) as exc:
            client.tag_resource(resourceArn=arn_b, tags=[{"key": "k", "value": "v"}])
        assert _code(exc) in ("AccessDeniedException", "AccessDenied")
        assert codeartifact.list_tags_for_resource(resourceArn=arn_b)["tags"] == []
    else:
        client.tag_resource(resourceArn=arn_b, tags=[{"key": "k", "value": "v"}])


def _signed_raw(client, method, path_and_query):
    """A signed request with its query string given as sent; returns the status and error code."""
    import urllib.error
    import urllib.request

    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    url = f"{ENDPOINT}{path_and_query}"
    signed = AWSRequest(method=method, url=url)
    SigV4Auth(client._request_signer._credentials, "codeartifact", "us-east-1").add_auth(signed)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method=method, headers=dict(signed.headers.items()))) as r:
            return r.status, None
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}").get("__type")


def _get_repository_raw(client, domain, repository_param):
    """A signed DescribeRepository with the repository query value given as sent, so a name can carry its own
    percent escape; returns the status and error code."""
    import urllib.error
    import urllib.request

    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    url = f"{ENDPOINT}/v1/repository?domain={domain}&repository={repository_param}"
    signed = AWSRequest(method="GET", url=url)
    SigV4Auth(client._request_signer._credentials, "codeartifact", "us-east-1").add_auth(signed)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=dict(signed.headers.items()))) as r:
            return r.status, None
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}").get("__type")


@pytest.mark.auth_contract
def test_an_encoded_name_cannot_reach_another_repository(iam_user, auth_enabled, codeartifact, domain):
    """The gate and the handler read the query value the same way, so a policy scoped to repo-a cannot be
    stretched to repo-b by encoding: "repo%252Db" is "repo%2Db" once decoded, and decoding it again is not
    the gate's or the handler's business."""
    for name in ("repo-a", "repo-b"):
        codeartifact.create_repository(domain=domain, repository=name)
    arn_a = codeartifact.describe_repository(domain=domain, repository="repo-a")["repository"]["arn"]
    user = iam_user(policy={"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "codeartifact:DescribeRepository", "Resource": arn_a}]})
    client = user.client("codeartifact")
    assert client.describe_repository(domain=domain, repository="repo-a")["repository"]["name"] == "repo-a"
    status, code = _get_repository_raw(client, domain, "repo%252Db")
    assert status in (400, 403) and code in ("ValidationException", "AccessDeniedException", "AccessDenied")
    status, _code_ = _get_repository_raw(client, domain, "repo-b")
    assert status == (403 if auth_enabled else 200)


@pytest.mark.auth_contract
def test_a_stray_resource_arn_does_not_change_what_a_request_is_authorized_against(
        iam_user, auth_enabled, codeartifact, domain):
    for name in ("repo-a", "repo-b"):
        codeartifact.create_repository(domain=domain, repository=name)
    arn_a = codeartifact.describe_repository(domain=domain, repository="repo-a")["repository"]["arn"]
    user = iam_user(policy={"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "codeartifact:*", "Resource": arn_a}]})
    client = user.client("codeartifact")
    status, _c = _signed_raw(client, "DELETE", f"/v1/repository?domain={domain}&repository=repo-b&resourceArn={quote(arn_a, safe='')}")
    assert status == (403 if auth_enabled else 200)
    if auth_enabled:
        assert codeartifact.describe_repository(domain=domain, repository="repo-b")["repository"]["name"] == "repo-b"


def test_a_percent_escape_in_a_name_is_decoded_once(codeartifact, domain):
    codeartifact.create_repository(domain=domain, repository="repo-b")
    # Decoded twice "repo%252Db" would find repo-b; decoded once it is "repo%2Db", not a repository name.
    assert _get_repository_raw(codeartifact, domain, "repo%252Db") == (400, "ValidationException")
    assert _get_repository_raw(codeartifact, domain, "repo-b")[0] == 200


# ---------------------------------------------------------------------------
# CloudFormation
# ---------------------------------------------------------------------------

def _wait(cfn, name, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        if not stack["StackStatus"].endswith("IN_PROGRESS"):
            return stack
        time.sleep(0.3)
    raise AssertionError(f"{name} still in progress")


def _template(domain_name, *, description="d1", tags=None, extra_repo=None):
    resources = {
        "Domain": {"Type": "AWS::CodeArtifact::Domain", "Properties": {
            "DomainName": domain_name, **({"Tags": tags} if tags else {})}},
        "Public": {"Type": "AWS::CodeArtifact::Repository", "Properties": {
            "DomainName": {"Fn::GetAtt": ["Domain", "Name"]}, "RepositoryName": "npm-public",
            "ExternalConnections": ["public:npmjs"]}},
        "Npm": {"Type": "AWS::CodeArtifact::Repository", "Properties": {
            "DomainName": {"Fn::GetAtt": ["Domain", "Name"]}, "RepositoryName": "npm",
            "Description": description,
            "Upstreams": [{"Fn::GetAtt": ["Public", "Name"]}]}},
    }
    if extra_repo:
        resources["Extra"] = extra_repo
    return json.dumps({"Resources": resources, "Outputs": {
        "DomainRef": {"Value": {"Ref": "Domain"}},
        "DomainArn": {"Value": {"Fn::GetAtt": ["Domain", "Arn"]}},
        "DomainName": {"Value": {"Fn::GetAtt": ["Domain", "Name"]}},
        "DomainOwner": {"Value": {"Fn::GetAtt": ["Domain", "Owner"]}},
        "DomainKey": {"Value": {"Fn::GetAtt": ["Domain", "EncryptionKey"]}},
        "RepoRef": {"Value": {"Ref": "Npm"}},
        "RepoArn": {"Value": {"Fn::GetAtt": ["Npm", "Arn"]}},
        "RepoName": {"Value": {"Fn::GetAtt": ["Npm", "Name"]}},
        "RepoDomainName": {"Value": {"Fn::GetAtt": ["Npm", "DomainName"]}},
        "RepoDomainOwner": {"Value": {"Fn::GetAtt": ["Npm", "DomainOwner"]}}}})


def _user_tags(codeartifact, arn):
    """The tags a template set, without the aws:cloudformation: ones CloudFormation adds."""
    return [t for t in codeartifact.list_tags_for_resource(resourceArn=arn)["tags"]
            if not t["key"].startswith("aws:cloudformation:")]


def _outputs(stack):
    return {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}


def test_cloudformation_domain_and_repositories(cfn, codeartifact):
    stack = f"cacfn-{uuid.uuid4().hex[:8]}"
    dom = _name("cfn")
    cfn.create_stack(StackName=stack, TemplateBody=_template(dom, tags=[{"Key": "t", "Value": "1"}]))
    try:
        s = _wait(cfn, stack)
        assert s["StackStatus"] == "CREATE_COMPLETE", s.get("StackStatusReason")
        out = _outputs(s)
        d = codeartifact.describe_domain(domain=dom)["domain"]
        assert out["DomainRef"] == out["DomainArn"] == d["arn"]
        assert out["DomainName"] == dom and out["DomainOwner"] == ACCOUNT
        assert out["DomainKey"] == d["encryptionKey"]
        r = codeartifact.describe_repository(domain=dom, repository="npm")["repository"]
        assert out["RepoRef"] == out["RepoArn"] == r["arn"]
        assert out["RepoName"] == "npm" and out["RepoDomainName"] == dom and out["RepoDomainOwner"] == ACCOUNT
        assert r["description"] == "d1" and r["upstreams"] == [{"repositoryName": "npm-public"}]
        pub = codeartifact.describe_repository(domain=dom, repository="npm-public")["repository"]
        assert pub["externalConnections"][0]["externalConnectionName"] == "public:npmjs"
        assert _user_tags(codeartifact, d["arn"]) == [{"key": "t", "value": "1"}]

        # An update changes the description in place and leaves the repository as it was.
        cfn.update_stack(StackName=stack, TemplateBody=_template(dom, description="d2",
                                                                 tags=[{"Key": "t", "Value": "2"}]))
        s = _wait(cfn, stack)
        assert s["StackStatus"] == "UPDATE_COMPLETE", s.get("StackStatusReason")
        assert codeartifact.describe_repository(domain=dom, repository="npm")["repository"]["description"] == "d2"
        assert _user_tags(codeartifact, d["arn"]) == [{"key": "t", "value": "2"}]
    finally:
        cfn.delete_stack(StackName=stack)
        _wait_deleted(cfn, stack)
    with pytest.raises(ClientError) as exc:
        codeartifact.describe_domain(domain=dom)
    assert _code(exc) == "ResourceNotFoundException"


def _wait_deleted(cfn, stack, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
                return
        except ClientError:
            return
        time.sleep(0.3)
    raise AssertionError(f"{stack} not deleted")


def test_cloudformation_external_connection_and_upstream_updates(cfn, codeartifact):
    stack = f"cacfn-{uuid.uuid4().hex[:8]}"
    dom = _name("cfn")

    def template(connections, upstreams):
        return json.dumps({"Resources": {
            "Domain": {"Type": "AWS::CodeArtifact::Domain", "Properties": {"DomainName": dom}},
            "Up": {"Type": "AWS::CodeArtifact::Repository", "Properties": {
                "DomainName": {"Fn::GetAtt": ["Domain", "Name"]}, "RepositoryName": "up"}},
            "Repo": {"Type": "AWS::CodeArtifact::Repository", "Properties": {
                "DomainName": {"Fn::GetAtt": ["Domain", "Name"]}, "RepositoryName": "repo",
                "ExternalConnections": connections,
                "Upstreams": [{"Fn::GetAtt": ["Up", "Name"]}] if upstreams else []}}}})

    cfn.create_stack(StackName=stack, TemplateBody=template(["public:pypi"], False))
    try:
        assert _wait(cfn, stack)["StackStatus"] == "CREATE_COMPLETE"
        repo = codeartifact.describe_repository(domain=dom, repository="repo")["repository"]
        assert repo["externalConnections"][0]["packageFormat"] == "pypi"
        cfn.update_stack(StackName=stack, TemplateBody=template([], True))
        assert _wait(cfn, stack)["StackStatus"] == "UPDATE_COMPLETE"
        repo = codeartifact.describe_repository(domain=dom, repository="repo")["repository"]
        assert repo["externalConnections"] == [] and repo["upstreams"] == [{"repositoryName": "up"}]
    finally:
        cfn.delete_stack(StackName=stack)
        _wait_deleted(cfn, stack)


def test_cloudformation_two_external_connections_fail_the_repository(cfn, codeartifact):
    stack = f"cacfn-{uuid.uuid4().hex[:8]}"
    dom = _name("cfn")
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps({"Resources": {
        "Domain": {"Type": "AWS::CodeArtifact::Domain", "Properties": {"DomainName": dom}},
        "Repo": {"Type": "AWS::CodeArtifact::Repository", "Properties": {
            "DomainName": {"Fn::GetAtt": ["Domain", "Name"]}, "RepositoryName": "repo",
            "ExternalConnections": ["public:npmjs", "public:pypi"]}}}}))
    try:
        assert _wait(cfn, stack)["StackStatus"] == "ROLLBACK_COMPLETE"
        reasons = " ".join(e.get("ResourceStatusReason", "")
                           for e in cfn.describe_stack_events(StackName=stack)["StackEvents"])
        assert "ExternalConnections for repositories are currently limited to 1" in reasons
    finally:
        cfn.delete_stack(StackName=stack)
        _wait_deleted(cfn, stack)


def test_cloudformation_renaming_a_repository_replaces_it(cfn, codeartifact):
    stack = f"cacfn-{uuid.uuid4().hex[:8]}"
    dom = _name("cfn")

    def template(repo_name):
        return json.dumps({"Resources": {
            "Domain": {"Type": "AWS::CodeArtifact::Domain", "Properties": {"DomainName": dom}},
            "Repo": {"Type": "AWS::CodeArtifact::Repository", "Properties": {
                "DomainName": {"Fn::GetAtt": ["Domain", "Name"]}, "RepositoryName": repo_name}}}})

    cfn.create_stack(StackName=stack, TemplateBody=template("first"))
    try:
        assert _wait(cfn, stack)["StackStatus"] == "CREATE_COMPLETE"
        cfn.update_stack(StackName=stack, TemplateBody=template("second"))
        assert _wait(cfn, stack)["StackStatus"] == "UPDATE_COMPLETE"
        assert [r["name"] for r in codeartifact.list_repositories_in_domain(domain=dom)["repositories"]] == ["second"]
    finally:
        cfn.delete_stack(StackName=stack)
        _wait_deleted(cfn, stack)


def test_cloudformation_permissions_policy_document_is_refused(cfn):
    stack = f"cacfn-{uuid.uuid4().hex[:8]}"
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps({"Resources": {"Domain": {
        "Type": "AWS::CodeArtifact::Domain", "Properties": {
            "DomainName": _name("cfn"), "PermissionsPolicyDocument": {"Version": "2012-10-17", "Statement": []}}}}}))
    try:
        s = _wait(cfn, stack)
        assert s["StackStatus"] in ("CREATE_FAILED", "ROLLBACK_COMPLETE")
    finally:
        cfn.delete_stack(StackName=stack)
