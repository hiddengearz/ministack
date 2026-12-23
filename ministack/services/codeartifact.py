"""
CodeArtifact control plane: domains, repositories, upstreams, external connections and tags.

Domains and repositories also come from the AWS::CodeArtifact::Domain and
AWS::CodeArtifact::Repository provisioners. Isolated VPC readers can install npm and
PyPI packages through upstream repositories and public external connections.
Verified assets are retained on disk. Publishing is unsupported.
Shapes follow the botocore codeartifact model (2018-09-22) and the CodeArtifact API reference.
"""

import base64
import copy
import json
import re
import secrets
import time
import uuid

from ministack.core.responses import (
    AccountRegionScopedDict,
    error_response_json,
    get_account_id,
    get_region,
    json_response,
)

_REST_JSON = "application/json"

_tokens = AccountRegionScopedDict()  # ephemeral, never persisted
_domains = AccountRegionScopedDict()        # domain name -> domain record
_repositories = AccountRegionScopedDict()   # "domain/repository" -> repository record

_DOMAIN_NAME = re.compile(r"^[a-z][a-z0-9\-]{0,48}[a-z0-9]$")
_REPOSITORY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{1,99}$")
_ACCOUNT_ID = re.compile(r"^[0-9]{12}$")

# The public repositories an external connection can name, and the package format each serves
# (https://docs.aws.amazon.com/codeartifact/latest/ug/external-connection.html#supported-public-repositories).
EXTERNAL_CONNECTIONS = {
    "public:npmjs": "npm",
    "public:pypi": "pypi",
    "public:maven-central": "maven",
    "public:maven-googleandroid": "maven",
    "public:maven-gradleplugins": "maven",
    "public:maven-commonsware": "maven",
    "public:nuget-org": "nuget",
    "public:ruby-gems-org": "ruby",
    "public:crates-io": "cargo",
}

DEFAULT_TOKEN_SECONDS = 43200


class CodeArtifactError(ValueError):
    """An API error: raised by the helpers, answered by handle_request and failing a CloudFormation resource."""

    def __init__(self, code, message, status, extra=None):
        super().__init__(message)
        self.code, self.status, self.extra = code, status, extra


def _not_found(message, resource_id, resource_type):
    return CodeArtifactError("ResourceNotFoundException", message, 404,
                             {"resourceId": resource_id, "resourceType": resource_type})


def _conflict(message, resource_id, resource_type):
    return CodeArtifactError("ConflictException", message, 409,
                             {"resourceId": resource_id, "resourceType": resource_type})


def _too_many_connections():
    return _invalid("ExternalConnections for repositories are currently limited to 1")


def _invalid(message):
    return CodeArtifactError("ValidationException", message, 400, {"reason": "FIELD_VALIDATION_FAILED"})


def reset():
    from ministack.services import codeartifact_packages
    codeartifact_packages.reset()
    _tokens.clear()
    _domains.clear()
    _repositories.clear()


def get_state():
    return copy.deepcopy({"domains": _domains, "repositories": _repositories})


def load_persisted_state(data):
    _domains.update(data.get("domains", {}))
    _repositories.update(data.get("repositories", {}))


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------

def _key(domain, name):
    return f"{domain}/{name}"


def _domain_arn(name):
    return f"arn:aws:codeartifact:{get_region()}:{get_account_id()}:domain/{name}"


def _repository_arn(domain, name):
    return f"arn:aws:codeartifact:{get_region()}:{get_account_id()}:repository/{domain}/{name}"


def _check_domain_name(name):
    if not isinstance(name, str) or not 2 <= len(name) <= 50 or not _DOMAIN_NAME.match(name):
        raise _invalid(f"1 validation error detected: Value '{name}' at 'domain' failed to satisfy constraint: "
                       "Member must satisfy regular expression pattern: [a-z][a-z0-9\\-]{0,48}[a-z0-9]")


def _check_repository_name(name):
    if not isinstance(name, str) or not _REPOSITORY_NAME.match(name):
        raise _invalid(f"1 validation error detected: Value '{name}' at 'repository' failed to satisfy constraint: "
                       "Member must satisfy regular expression pattern: [A-Za-z0-9][A-Za-z0-9._\\-]{1,99}")


def _check_owner(owner):
    """Only this account's domains exist here; another account's is not found."""
    if owner is None:
        return
    if not _ACCOUNT_ID.match(str(owner)):
        raise _invalid(f"1 validation error detected: Value '{owner}' at 'domainOwner' failed to satisfy constraint: "
                       "Member must satisfy regular expression pattern: [0-9]{12}")


def _get_domain(name, owner=None):
    _check_domain_name(name)
    _check_owner(owner)
    domain = _domains.get(name) if owner in (None, get_account_id()) else None
    if domain is None:
        raise _not_found(f"Domain '{name}' not found", name, "domain")
    return domain


def _get_repository(domain, name, owner=None):
    _get_domain(domain, owner)
    _check_repository_name(name)
    repo = _repositories.get(_key(domain, name))
    if repo is None:
        raise _not_found(f"Repository '{name}' not found in domain '{domain}'", name, "repository")
    return repo


def _tag_list(tags):
    if tags is None:
        return {}
    if not isinstance(tags, list) or not all(isinstance(t, dict) and "key" in t and "value" in t for t in tags):
        raise _invalid("tags must be a list of key and value pairs")
    return {t["key"]: t["value"] for t in tags}


def _describe_domain(domain):
    out = {k: domain[k] for k in ("name", "owner", "arn", "status", "createdTime", "encryptionKey")}
    out["repositoryCount"] = sum(1 for r in _repositories.values() if r["domainName"] == domain["name"])
    out["assetSizeBytes"] = 0
    return out


def _describe_repository(repo):
    out = {k: repo[k] for k in ("name", "administratorAccount", "domainName", "domainOwner", "arn")}
    if repo.get("description"):
        out["description"] = repo["description"]
    out["upstreams"] = [{"repositoryName": n} for n in repo["upstreams"]]
    out["externalConnections"] = [
        {"externalConnectionName": c, "packageFormat": EXTERNAL_CONNECTIONS[c], "status": "AVAILABLE"}
        for c in repo["externalConnections"]]
    out["createdTime"] = repo["createdTime"]
    return out


def _summarize_repository(repo):
    out = _describe_repository(repo)
    del out["upstreams"], out["externalConnections"]
    return out


def _default_encryption_key():
    """CodeArtifact encrypts with one AWS managed key per account and region when none is given: every
    such domain reports the same ARN (measured on AWS)."""
    key_id = uuid.uuid5(uuid.NAMESPACE_URL, f"codeartifact/{get_account_id()}/{get_region()}")
    return f"arn:aws:kms:{get_region()}:{get_account_id()}:key/{key_id}"


def create_domain(name, encryption_key=None, tags=None):
    _check_domain_name(name)
    if name in _domains:
        raise _conflict(f"Domain '{name}' already exists", name, "domain")
    if encryption_key is not None and not encryption_key:
        raise _invalid("encryptionKey must not be empty")
    domain = {
        "name": name, "owner": get_account_id(), "arn": _domain_arn(name), "status": "Active",
        "createdTime": time.time(),
        "encryptionKey": encryption_key or _default_encryption_key(),
        "tags": _tag_list(tags),
    }
    _domains[name] = domain
    return domain


def delete_domain(name, owner=None):
    domain = _get_domain(name, owner)
    if any(r['domainName'] == name for r in _repositories.values()):
        raise _conflict("Domain must contain 0 repositories before deletion", name, "domain")
    del _domains[name]
    return {**domain, "status": "Deleted"}


def _upstream_names(upstreams, domain, own_name=None):
    names = []
    for upstream in upstreams or []:
        name = upstream.get("repositoryName") if isinstance(upstream, dict) else upstream
        _check_repository_name(name)
        if name == own_name:
            raise _invalid("A repository cannot be its own upstream")
        if _key(domain, name) not in _repositories:
            raise _not_found(f"Repository '{name}' not found in domain '{domain}'", name, "repository")
        if name in names:
            raise _invalid(f"Upstream repository '{name}' is listed more than once")
        names.append(name)
    return names


def _connection(name):
    if name not in EXTERNAL_CONNECTIONS:
        raise _not_found(f"External connection '{name}' not found", name, "repository")
    return name


def create_repository(domain, name, description=None, upstreams=None, tags=None, owner=None, external_connections=()):
    parent = _get_domain(domain, owner)
    _check_repository_name(name)
    if _key(domain, name) in _repositories:
        raise _conflict(f"Repository '{name}' already exists in domain '{domain}'", name, "repository")
    if description is not None and len(description) > 1000:
        raise _invalid("description must be at most 1000 characters")
    connections = [_connection(c) for c in external_connections]
    if len(connections) > 1:
        raise _too_many_connections()
    repo = {
        "name": name, "administratorAccount": parent["owner"], "domainName": domain, "domainOwner": parent["owner"],
        "arn": _repository_arn(domain, name), "description": description or "", "createdTime": time.time(),
        "upstreams": _upstream_names(upstreams, domain, name), "externalConnections": connections,
        "tags": _tag_list(tags),
    }
    _repositories[_key(domain, name)] = repo
    return repo


def update_repository(domain, name, description=None, upstreams=None, owner=None):
    """Omitted members stay as they are; an empty upstreams list clears them."""
    repo = _get_repository(domain, name, owner)
    if description is not None:
        if len(description) > 1000:
            raise _invalid("description must be at most 1000 characters")
        repo["description"] = description
    if upstreams is not None:
        repo["upstreams"] = _upstream_names(upstreams, domain, name)
    _repositories[_key(domain, name)] = repo
    return repo


def delete_repository(domain, name, owner=None):
    repo = _get_repository(domain, name, owner)
    del _repositories[_key(domain, name)]
    return repo


def associate_external_connection(domain, name, connection, owner=None):
    repo = _get_repository(domain, name, owner)
    _connection(connection)
    if repo["externalConnections"] and connection not in repo["externalConnections"]:
        raise _too_many_connections()
    repo["externalConnections"] = [connection]
    _repositories[_key(domain, name)] = repo
    return repo


def disassociate_external_connection(domain, name, connection, owner=None):
    repo = _get_repository(domain, name, owner)
    _connection(connection)
    if connection not in repo["externalConnections"]:
        raise _not_found(f"Repository '{name}' has no external connection '{connection}'", connection, "repository")
    repo["externalConnections"] = [c for c in repo["externalConnections"] if c != connection]
    _repositories[_key(domain, name)] = repo
    return repo


def set_tags(record, tags):
    """Replace a record's tags; CloudFormation owns the whole set."""
    record["tags"] = _tag_list(tags)


def find_by_arn(arn):
    """The domain or repository record an ARN names, or a not-found error."""
    prefix = f"arn:aws:codeartifact:{get_region()}:{get_account_id()}:"
    if isinstance(arn, str) and arn.startswith(prefix):
        kind, _, rest = arn[len(prefix):].partition("/")
        if kind == "domain" and rest in _domains:
            return _domains[rest]
        if kind == "repository":
            domain, _, name = rest.partition("/")
            if _key(domain, name) in _repositories:
                return _repositories[_key(domain, name)]
    raise _not_found(f"Resource '{arn}' not found", str(arn), "repository")


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

def _reply(data, status=200):
    return json_response(data, status, content_type=_REST_JSON)


def _page(items, max_results, next_token):
    """One page of an ordered list: the token is the last item's key, which AWS leaves opaque."""
    if max_results is None:
        max_results = 50
    if not isinstance(max_results, int) or not 1 <= max_results <= 1000:
        raise _invalid(f"1 validation error detected: Value '{max_results}' at 'maxResults' failed to satisfy "
                       "constraint: Member must have value between 1 and 1000")
    keys = [k for k, _ in items]
    start = 0
    if next_token:
        try:
            last = base64.urlsafe_b64decode(next_token.encode()).decode()
        except (ValueError, UnicodeError):
            raise _invalid("Invalid nextToken") from None
        start = next((i for i, k in enumerate(keys) if k > last), len(keys))
    chunk = items[start:start + max_results]
    token = None
    if start + max_results < len(items):
        token = base64.urlsafe_b64encode(chunk[-1][0].encode()).decode()
    return [v for _, v in chunk], token


def _int(value, name):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        raise _invalid(f"Value '{value}' at '{name}' is not a number") from None


def _q(data, key):
    value = data.get(key)
    return value[0] if isinstance(value, list) else value


def _create_domain(data, q):
    return _reply({"domain": _describe_domain(create_domain(q("domain"), data.get("encryptionKey"), data.get("tags")))})


def _describe_domain_op(data, q):
    return _reply({"domain": _describe_domain(_get_domain(q("domain"), q("domain-owner")))})


def _delete_domain_op(data, q):
    deleted = delete_domain(q("domain"), q("domain-owner"))
    return _reply({"domain": {**{k: deleted[k] for k in ("name", "owner", "arn", "status", "createdTime",
                                                         "encryptionKey")},
                              "repositoryCount": 0, "assetSizeBytes": 0}})


def _list_domains(data, q):
    items = sorted(((n, {k: d[k] for k in ("name", "owner", "arn", "status", "createdTime", "encryptionKey")})
                    for n, d in _domains.items()), key=lambda i: i[0])
    page, token = _page(items, data.get("maxResults"), data.get("nextToken"))
    return _reply({"domains": page, **({"nextToken": token} if token else {})})


def _create_repository(data, q):
    repo = create_repository(q("domain"), q("repository"), data.get("description"), data.get("upstreams"),
                             data.get("tags"), q("domain-owner"))
    return _reply({"repository": _describe_repository(repo)})


def _describe_repository_op(data, q):
    return _reply({"repository": _describe_repository(_get_repository(q("domain"), q("repository"), q("domain-owner")))})


def _update_repository(data, q):
    repo = update_repository(q("domain"), q("repository"), data.get("description"), data.get("upstreams"),
                             q("domain-owner"))
    return _reply({"repository": _describe_repository(repo)})


def _delete_repository_op(data, q):
    return _reply({"repository": _describe_repository(delete_repository(q("domain"), q("repository"),
                                                                        q("domain-owner")))})


def _list_repositories_op(domain, prefix, max_results, next_token):
    if prefix is not None:
        _check_prefix(prefix)
    items = sorted((k, _summarize_repository(r)) for k, r in _repositories.items()
                   if (domain is None or r["domainName"] == domain) and (not prefix or r["name"].startswith(prefix)))
    page, token = _page(items, _int(max_results, "maxResults"), next_token)
    return _reply({"repositories": page, **({"nextToken": token} if token else {})})


def _check_prefix(prefix):
    if not re.match(r"^[A-Za-z0-9._\-]+$", prefix) or len(prefix) > 100:
        raise _invalid(f"Value '{prefix}' at 'repositoryPrefix' is not a valid prefix")


def _list_repositories(data, q):
    return _list_repositories_op(None, q("repository-prefix"), q("max-results"), q("next-token"))


def _list_repositories_in_domain(data, q):
    _get_domain(q("domain"), q("domain-owner"))
    return _list_repositories_op(q("domain"), q("repository-prefix"), q("max-results"), q("next-token"))


def _associate_external_connection(data, q):
    return _reply({"repository": _describe_repository(associate_external_connection(
        q("domain"), q("repository"), q("external-connection"), q("domain-owner")))})


def _disassociate_external_connection(data, q):
    return _reply({"repository": _describe_repository(disassociate_external_connection(
        q("domain"), q("repository"), q("external-connection"), q("domain-owner")))})


def _tag_resource(data, q):
    record = find_by_arn(q("resourceArn"))
    record["tags"].update(_tag_list(data.get("tags")))
    return _reply({})


def _untag_resource(data, q):
    record = find_by_arn(q("resourceArn"))
    for key in data.get("tagKeys") or []:
        record["tags"].pop(key, None)
    return _reply({})


def _list_tags_for_resource(data, q):
    record = find_by_arn(q("resourceArn"))
    return _reply({"tags": [{"key": k, "value": v} for k, v in record["tags"].items()]})


def _get_authorization_token(access_key, q):
    domain = _get_domain(q("domain"), q("domain-owner"))
    duration = _int(q("duration"), "durationSeconds")
    if duration is not None and duration != 0 and not 900 <= duration <= DEFAULT_TOKEN_SECONDS:
        raise _invalid(f"1 validation error detected: Value '{duration}' at 'durationSeconds' failed to satisfy "
                       "constraint: Member must be 0 or between 900 and 43200")
    token = secrets.token_urlsafe(48)
    expires = time.time() + (duration or DEFAULT_TOKEN_SECONDS)
    for value, (_, _, expiry) in _tokens.items():
        if expiry <= time.time():
            _tokens.pop(value, None)
    _tokens[token] = domain["name"], access_key, expires
    return _reply({"authorizationToken": token, "expiration": expires})


_FORMATS = {"npm", "pypi", "maven", "nuget", "swift", "generic", "ruby", "cargo"}


def _repository_endpoint(data, q):
    domain, name, fmt = q("domain"), q("repository"), q("format")
    _get_repository(domain, name, q("domain-owner"))
    if fmt not in _FORMATS:
        raise _invalid("Invalid package format")
    host = f"{domain}-{get_account_id()}.d.codeartifact.{get_region()}.amazonaws.com"
    return _reply({"repositoryEndpoint": f"https://{host}/{fmt}/{name}/"})


async def package_request(method, host, path, headers, doc, receive=None, raw_path=""):
    from ministack import app
    from ministack.core import iam_evaluator, vpc_gateway

    domain = host.removesuffix(f"-{get_account_id()}.d.codeartifact.{get_region()}.amazonaws.com")
    fmt, _, rest = path[1:].partition("/")
    name, _, package = rest.partition("/")
    # Ingested packages default to Upstream ALLOW and Publish BLOCK.
    # https://docs.aws.amazon.com/codeartifact/latest/ug/package-origin-controls.html
    if (method not in ("GET", "HEAD") or fmt not in _FORMATS or not _DOMAIN_NAME.fullmatch(domain)
            or not _REPOSITORY_NAME.fullmatch(name)):
        return vpc_gateway.DENIED
    # https://docs.aws.amazon.com/codeartifact/latest/ug/npm-auth.html
    scheme, _, token = headers.get("authorization", "").partition(" ")
    if scheme.lower() == "basic":
        try:
            # https://docs.aws.amazon.com/codeartifact/latest/ug/python-configure-pip.html
            user, _, token = base64.b64decode(token, validate=True).decode().partition(":")
            if user != "aws":
                token = ""
        except ValueError:
            token = ""
    elif scheme.lower() != "bearer":
        token = ""
    issued, key, expires = _tokens.get(token, (None, None, 0))
    if issued != domain or expires <= time.time():
        return 401, {"WWW-Authenticate": 'Basic realm="CodeArtifact"'}, b"Unauthorized"
    action, arn = "codeartifact:ReadFromRepository", _repository_arn(domain, name)
    if not vpc_gateway.allows(doc, key, [(action, arn)]):
        return vpc_gateway.DENIED
    if app.AUTH and iam_evaluator.enforce(key, action, "codeartifact", get_region(), resource_arn=arn):
        return vpc_gateway.DENIED
    # Hypercorn decodes the path once. Only npm's scope separator may be an encoded slash.
    if "%2f" in raw_path.lower() and not re.fullmatch(
            r"/npm/[^/%]+/(?:@|%40)[^/%]+%2[fF][^/%]+(?:/-/[^/%]+)?", raw_path):
        return 404, {}, b"Not Found"
    repo = _repositories.get(_key(domain, name))
    if repo and fmt in ("npm", "pypi"):
        from ministack.services import codeartifact_packages
        base = f"https://{host}/{fmt}/{name}/"
        return await codeartifact_packages.read(repo, fmt, package, base, headers.get("accept", "*/*"),
                                                key, method == "HEAD", receive)
    return 404, {}, b"Not Found"


_ROUTES = {
    ("POST", "/v1/domain"): _create_domain,
    ("GET", "/v1/domain"): _describe_domain_op,
    ("DELETE", "/v1/domain"): _delete_domain_op,
    ("POST", "/v1/domains"): _list_domains,
    ("POST", "/v1/repository"): _create_repository,
    ("GET", "/v1/repository"): _describe_repository_op,
    ("PUT", "/v1/repository"): _update_repository,
    ("DELETE", "/v1/repository"): _delete_repository_op,
    ("POST", "/v1/repositories"): _list_repositories,
    ("POST", "/v1/domain/repositories"): _list_repositories_in_domain,
    ("POST", "/v1/repository/external-connection"): _associate_external_connection,
    ("DELETE", "/v1/repository/external-connection"): _disassociate_external_connection,
    ("POST", "/v1/tag"): _tag_resource,
    ("POST", "/v1/untag"): _untag_resource,
    ("POST", "/v1/tags"): _list_tags_for_resource,
    ("GET", "/v1/repository/endpoint"): _repository_endpoint,
    ("POST", "/v1/authorization-token"): _get_authorization_token,
}


async def handle_request(method, path, headers, body, query_params):
    try:
        data = json.loads(body) if body else {}
    except json.JSONDecodeError:
        return error_response_json("SerializationException", "Invalid JSON", 400, content_type=_REST_JSON)
    route = _ROUTES.get((method, path.rstrip("/") or "/"))
    if route is None:
        return error_response_json("UnknownOperationException", f"Unknown operation {method} {path}", 404,
                                   content_type=_REST_JSON)

    def q(name):
        # The router has decoded the query string once; the IAM gate reads the same value.
        return _q(query_params or {}, name)

    try:
        if route is _get_authorization_token:
            from ministack.core.router import extract_access_key_id
            return route(extract_access_key_id(headers, query_params), q)
        return route(data, q)
    except CodeArtifactError as exc:
        return error_response_json(exc.code, str(exc), exc.status, exc.extra, content_type=_REST_JSON)
