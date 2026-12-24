# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""Restricted ASGI entry point. Never passes through admin or fallback routes."""
import json
import re
import secrets
import threading
import time
from functools import lru_cache
from urllib.parse import parse_qs

from ministack.core import iam_evaluator, vpc_dns, vpc_endpoints
from ministack.core.responses import get_account_id, get_region, new_uuid, set_request_client_ip, set_request_id
from ministack.core.router import extract_access_key_id
from ministack.core.sigv4 import decode_header_value

DENIED = (403, {}, b"Forbidden")


class ExecutionRole:
    """A private STS role session. Never registered on global IMDS or ECS routes."""
    def __init__(self, role, name):
        if not re.fullmatch(rf"arn:[a-z0-9-]+:iam::{get_account_id()}:role/.+", role):
            raise ValueError("Expected an execution role in the workload account")
        self.record = {"RoleArn": role, "TaskArn": name, "keys": [], "Expiration": 0}
        self.lock = threading.Lock()

    def environment(self):
        from ministack.services import imds
        with self.lock:
            imds._issue_task_session(self.record)
            return {"AWS_ACCESS_KEY_ID": self.record["AccessKeyId"],
                    "AWS_SECRET_ACCESS_KEY": self.record["SecretAccessKey"],
                    "AWS_SESSION_TOKEN": self.record["Token"]}

    def close(self):
        from ministack.services import sts
        with self.lock:
            for key in self.record.get("keys", []):
                sts._sessions.pop(key, None)
            self.record.clear()


class MMDS(ExecutionRole):
    """Serve only the role belonging to this interface."""
    def __init__(self, role, required, name=None):
        super().__init__(role, new_uuid())
        self.required = required
        self.name = name or role.rsplit("/", 1)[-1]
        self.tokens = {}

    def request(self, method, path, headers):
        from ministack.services import imds

        with self.lock:
            if not self.record:
                return DENIED
            now = time.monotonic()
            if method == "PUT" and path == "/latest/api/token":
                ttl = headers.get("x-aws-ec2-metadata-token-ttl-seconds", "")
                if not re.fullmatch("[0-9]{1,5}", ttl) or not 1 <= int(ttl) <= 21600:
                    return 400, {}, b""
                if "x-forwarded-for" in headers:
                    return DENIED
                token = secrets.token_urlsafe(32)
                if len(self.tokens) >= 128:
                    self.tokens.pop(next(iter(self.tokens)))
                self.tokens[token] = now + int(ttl)
                return 200, {"X-aws-ec2-metadata-token-ttl-seconds": ttl}, token.encode()
            token = headers.get("x-aws-ec2-metadata-token")
            if (self.required or token is not None) and self.tokens.get(token, 0) <= now:
                return 401, {}, b""
            base = "/latest/meta-data/iam/security-credentials"
            role = self.name
            if method == "GET" and path in (base, base + "/"):
                return 200, {}, role.encode()
            if method == "GET" and path == base + "/" + role:
                doc = imds._ecs_task_credentials_doc(self.record)
                doc.pop("RoleArn")
                return imds._json_resp(dict(doc, Code="Success", Type="AWS-HMAC",
                                            LastUpdated=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
            return DENIED


async def _metadata(task, method, path, headers=None):
    from ministack.services import ecs_metadata, imds

    if task and task.get("mmds"):
        return task["mmds"].request(method, path, headers or {})
    if method != "GET" or not task:
        return DENIED
    credential = task.get("_credentials_id")
    if credential and path == f"/v2/credentials/{credential}":
        # CodeBuild also uses the ECS credential protocol, but its session
        # belongs only to this interface, never the shared task listener.
        role = task.get("build_role")
        if role:
            with role.lock:
                if not role.record:
                    return DENIED
                return imds._json_resp(imds._ecs_task_credentials_doc(role.record))
        return imds.plain_credentials_response(path)
    if path.startswith("/v4/") and path.split("/", 3)[2] in task.get("_metadata_tokens", ()):
        return await ecs_metadata.handle_request(method, path, {}, b"", {})
    return DENIED


def _host_ok(host, ep, service):
    names = vpc_endpoints.private_names(service, get_region())
    names.extend(d["DnsName"] for d in ep.get("DnsEntries", []))
    return any(vpc_dns.matches(pattern, host) for pattern in names)


def _s3_checks(checks):
    """Each S3 check on every resource it reaches: an access point and the bucket behind it both have to be allowed."""
    from ministack.core.iam_actions import S3_FOREIGN_STEP, s3_access_point_resources
    for action, resource in checks:
        for arn, keys in s3_access_point_resources(resource, action) if isinstance(resource, str) else [(resource, {})]:
            yield action, arn, {k: v for k, v in keys.items() if k != S3_FOREIGN_STEP}


def _in_region(headers, params):
    """Handlers use the region a request is signed for, so it has to be the endpoint's own."""
    from ministack.core.router import extract_signed_region
    signed = headers.get("authorization", "").startswith("AWS4-") or any(
        k.lower() == "x-amz-credential" for k in params)
    return not signed or extract_signed_region(headers, params) == get_region()


def _json_request(headers, body):
    """A request that is what the JSON protocol handlers will read."""
    if not headers.get("x-amz-target") or not headers.get("content-type", "").startswith("application/x-amz-json-1."):
        return False
    try:
        data = json.loads(body or b"{}")
    except (ValueError, RecursionError):
        return False
    return isinstance(data, dict)


# The operations an endpoint policy can allow, and the fields that name their resource. AWS checks log stream
# operations on the stream: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html
_JSON_RESOURCES = {
    "logs": {
        "DescribeLogGroups": (),
        **dict.fromkeys(("CreateLogGroup", "DescribeLogStreams", "FilterLogEvents"), ("logGroupName",)),
        **dict.fromkeys(("CreateLogStream", "PutLogEvents", "GetLogEvents"), ("logGroupName", "logStreamName")),
    },
    "ecr": {
        "GetAuthorizationToken": (),
        **dict.fromkeys((
            "BatchCheckLayerAvailability", "BatchDeleteImage", "BatchGetImage", "CompleteLayerUpload",
            "CreateRepository", "DescribeImages", "GetDownloadUrlForLayer", "InitiateLayerUpload", "ListImages",
            "PutImage", "UploadLayerPart"), ("repositoryName",)),
    },
}
# Other ways to name a resource. The policy check doesn't read them, so a request can't use them.
_OTHER_NAMES = {"logGroupIdentifier", "logGroupIdentifiers", "logGroupNames", "repositoryNames",
                "resourceArn", "resourceArns", "resourceIdentifier"}


def _json_resource(service, operation, body):
    """The one resource a JSON request names, "*" for an operation without one, or None to refuse it."""
    fields = _JSON_RESOURCES[service].get(operation)
    data = json.loads(body or b"{}")
    if fields is None or _OTHER_NAMES & data.keys():
        return None
    names = [data.get(field) for field in fields]
    if any(not isinstance(name, str) or not name or ":" in name for name in names):
        return None
    if not names:
        return "*"
    kind = "log-group:" if service == "logs" else "repository/"
    return f"arn:aws:{service}:{get_region()}:{get_account_id()}:{kind}" + ":log-stream:".join(names)


def allows(doc, key, checks, *, verify=False):
    """An endpoint allow is necessary, never sufficient for IAM authorization."""
    from ministack import app
    from ministack.core.responses import request_scope, set_request_account_id
    from ministack.services import s3

    if doc is None or doc == "":
        return True
    if not checks:
        return False
    arn, kind, account, keys = "*", "Anonymous", "anonymous", {}
    if key:
        with request_scope(get_account_id(), get_region()):
            try:
                set_request_account_id(app._request_account_scope(key))
            except iam_evaluator.AmbiguousAccessKeyError:
                return False
            account = get_account_id()
            if verify and app.AUTH and isinstance(iam_evaluator.authenticate(key, account), iam_evaluator.AuthError):
                return False
            principal = iam_evaluator.resolve_principal(key, account)
            if isinstance(principal, iam_evaluator.AuthError):
                if app.AUTH:
                    return False
                arn, kind = f"arn:aws:iam::{account}:root", "Root"
            else:
                arn, kind, keys = principal.arn, principal.type, principal.keys
    for action, resource, context in _s3_checks(checks):
        if not action or not isinstance(resource, str) or not resource:
            return False
        owner = context.get("s3:DataAccessPointAccount") or get_account_id()
        if resource.startswith("arn:aws:s3:::"):
            owner = s3._bucket_owner_account(resource.split(":::")[1].split("/")[0]) or owner
        context = {**{k.lower(): v for k, v in context.items()}, "aws:resourceaccount": owner}
        if action == "sts:GetServiceBearerToken":
            context["sts:awsservicename"] = "codeartifact.amazonaws.com"
        ctx = iam_evaluator.EvalContext(arn, kind, account, action, resource, get_region(),
                                        principal_keys=keys, service_context=context)
        if iam_evaluator.evaluate_resource_policy(doc, ctx).decision != "Allow":
            return False
    return True


# extract_resource_arn also returns '*' when it cannot resolve a resource.
# Accept that sentinel only for known unscoped operations.
_GLOBAL = {
    "s3:ListAllMyBuckets", "logs:DescribeLogGroups", "ecr:GetAuthorizationToken",
    "codeartifact:ListDomains", "codeartifact:ListRepositories",
}


@lru_cache(maxsize=32)
def _operations(service):
    from ministack.core.iam_actions import _load_botocore_model
    model = _load_botocore_model(service)
    return frozenset((model or {}).get("operations", {}))


def service_allowed(service, method, path, headers, body, params):
    from ministack.core import iam_actions as actions
    from ministack.services import s3

    doc = (iam_evaluator.request_endpoint.get() or {}).get("PolicyDocument")
    if doc is None or doc == "":
        return True
    action = actions.extract_iam_action(service, method, path, headers, body, params)
    # JSON operation names originate on the wire. REST actions
    # already come from method/path mappings and can differ from SDK names.
    if not action or (service != "s3" and action.partition(":")[2] not in _operations(service)):
        return False
    region, account = get_region(), get_account_id()
    if action == "ecr:DescribeRepositories":
        resources = actions.ecr_repository_arns(body, region, account)
        return allows(doc, extract_access_key_id(headers, params), [(action, arn) for arn in resources])
    if service in _JSON_RESOURCES:
        resource = _json_resource(service, action.partition(":")[2], body)
    else:
        resource = actions.extract_resource_arn(service, method, path, headers, body, params, region, account)
    if action == "codeartifact:GetAuthorizationToken":
        domain = actions._query_param(params, "domain")
        resource = f"arn:aws:codeartifact:{region}:{account}:domain/{domain}" if domain else None
    if action == "codeartifact:GetRepositoryEndpoint" and ":repository/" not in resource:
        return False
    if resource == "*" and action not in _GLOBAL:
        return False
    checks = [(action, resource)]
    if service == "s3":
        bucket, key = s3._parse_bucket_key(path, headers)
        if key:
            checks = [(action, f"arn:aws:s3:::{bucket}/{key}")]
        merged = s3._merge_hoisted_amz_headers(headers, params)
        checks.extend(actions.s3_additional_checks(method, path, merged, body, params))
    elif action == "codeartifact:GetAuthorizationToken":
        checks.append(("sts:GetServiceBearerToken", "*"))
    return allows(doc, extract_access_key_id(headers, params), checks)


def _registry_checks(method, path, params):
    from ministack.services import ecr
    verb, repo, _ = ecr._parse_v2_path(path) or (None, "", "")
    action = {
        ("manifest", "HEAD"): "BatchGetImage", ("manifest", "GET"): "BatchGetImage",
        ("blob", "GET"): "GetDownloadUrlForLayer", ("blob", "HEAD"): "BatchCheckLayerAvailability",
        ("blob_uploads", "POST"): "InitiateLayerUpload", ("blob_upload_session", "PATCH"): "UploadLayerPart",
        ("blob_upload_session", "PUT"): "CompleteLayerUpload", ("manifest", "PUT"): "PutImage",
        ("manifest", "DELETE"): "BatchDeleteImage", ("tags_list", "GET"): "ListImages",
    }.get((verb, method))
    if not action or not repo:
        return []
    arn = ecr._repo_arn(repo)
    checks = [("ecr:" + action, arn)]
    if verb == "blob_uploads" and "digest" in params:
        checks.extend([("ecr:UploadLayerPart", arn), ("ecr:CompleteLayerUpload", arn)])
    if verb == "blob_uploads" and "mount" in params:
        source = (params.get("from") or [repo])[0]
        checks.append(("ecr:GetDownloadUrlForLayer", ecr._repo_arn(source)))
    return checks


async def _route(ep, method, path, headers, body, params, request_id, raw_path, query, sni, receive=None):
    from ministack import app
    from ministack.services import s3

    service = vpc_endpoints.service_of(ep)
    host = headers.get("host", "").lower().removesuffix(":443")
    if (service not in vpc_endpoints.ROUTES or not _host_ok(host, ep, service)
            or (sni and not _host_ok(sni.lower(), ep, service))
            or not path.startswith("/") or path.lstrip("/").startswith(("_ministack", "_aws/"))):
        return DENIED
    doc = ep.get("PolicyDocument")
    signed = s3.signed_service(headers, params)
    if signed and signed != service.split(".")[0]:
        return DENIED
    if not _in_region(headers, params):
        return DENIED
    if service != "execute-api" and any(len(values) > 1 for values in params.values()):
        return DENIED  # The check and the handler could each pick another value.
    if service in ("logs", "ecr.api"):
        if path != "/" or method != "POST" or params or not _json_request(headers, body):
            return DENIED
    elif service in ("execute-api", "s3", "ecr.dkr", "codeartifact.api", "codeartifact.repositories") and headers.get("x-amz-target"):
        return DENIED

    # These are final dispatches, never a fallback to the general app. The
    # normal service path checks its own actual routing decision in app.py.
    if app._EXECUTE_API_RE.fullmatch(host):
        if not vpc_endpoints.permits(service, "execute-api"):
            return DENIED
        from ministack.core.arn import execute_api_arn
        from ministack.services import apigateway_v1 as rest
        api_id, stage, resource = app._parse_execute_api_url(host, path)
        if resource.startswith("/@connections/"):
            return DENIED
        stage, resource = app._resolve_stage_and_path(api_id, stage, resource)
        arn = execute_api_arn(get_region(), get_account_id(), api_id, stage, method, resource)
        checks = [("execute-api:Invoke", arn)]
        key = extract_access_key_id(headers)
        if not allows(doc, key, checks, verify=True):
            return DENIED
        api = rest._rest_apis.get(api_id)
        if api:
            policy = rest.rest_api_policy_for_arn(arn)[0]
            config = api.get("endpointConfiguration") or {}
            private = "PRIVATE" in config.get("types", config.get("Types", []))
            if private and not policy:
                return DENIED
            if (private or "aws:sourcevpce" in policy.lower()) and not allows(policy, key, checks, verify=True):
                return DENIED
        return await app._handle_execute_api_request(
            host, path, method, headers, body, params, raw_path, query, local_only=True)
    if service == "execute-api":
        return DENIED
    if service == "ecr.dkr":
        from ministack.services import ecr
        if not app._is_ecr_registry_path(path) or not vpc_endpoints.permits(service, "registry"):
            return DENIED
        if host != f"{get_account_id()}.dkr.ecr.{get_region()}.amazonaws.com":
            return DENIED
        # Every Docker client starts with this version check. It names no repository, so no policy covers it.
        ping = method in ("GET", "HEAD") and path.rstrip("/") == "/v2"
        key, checks = ecr.endpoint_access_key(headers), _registry_checks(method, path, params)
        # A private registry needs a login whatever AUTH says, and Docker sends its saved one only after this.
        if not key:
            return 401, {"WWW-Authenticate": 'Basic realm="ecr"', "Docker-Distribution-Api-Version": "registry/2.0"}, b""
        if not ping and (not checks or not allows(doc, key, checks, verify=True)):
            return DENIED
        if app.AUTH and any(iam_evaluator.enforce(key, action, "ecr", get_region(), resource_arn=arn)
                            for action, arn in checks):
            return DENIED
        return await app._handle_ecr_registry_request(method, path, headers, body, params)
    if service == "s3" and app._extract_s3_vhost_bucket(host) and ".vpce.amazonaws.com" not in host:
        if not vpc_endpoints.permits(service, "s3"):
            return DENIED
        bucket = app._extract_s3_vhost_bucket(host)
        point = app._ACCESS_POINT_HOST_RE.match(bucket)
        if doc and point and s3.access_point_regions(point["name"], point["account"]):
            return DENIED  # The policy is checked on bucket names. Use the access point's alias.
        target = "/" + bucket + path
        if not service_allowed("s3", method, target, headers, body, params):
            return DENIED
        return await app._handle_s3_vhost_request(host, path, method, headers, body, params)
    if service.startswith("codeartifact."):
        from ministack.services import codeartifact
        if service == "codeartifact.repositories":
            return await codeartifact.package_request(method, host, path, headers, doc, receive, raw_path)
        if (method, path.rstrip("/")) not in codeartifact._ROUTES:
            return DENIED
    return await app._dispatch_service_request(method, path, headers, body, params, request_id,
                                               endpoint_service=service)


async def dispatch(scope, receive, send, current, task, eni, ep, sni=None):
    from ministack import app

    if scope["type"] != "http":
        await send({"type": "websocket.close", "code": 1008})
        return
    method, path = scope["method"], scope["path"]
    response = DENIED
    headers = {}
    for key, value in scope["headers"]:
        key = key.decode("ascii").lower()
        # Docker sends one Accept field per supported manifest media type.
        if key == "accept" and key in headers and ep and vpc_endpoints.service_of(ep) == "ecr.dkr":
            headers[key] += ", " + decode_header_value(value)
            continue
        if key in headers:
            await app._send_if_handled(send, DENIED)
            return
        headers[key] = decode_header_value(value)
    raw_path = scope.get("raw_path", b"/").decode("latin-1")
    query = scope["query_string"].decode("latin-1")
    params = parse_qs(query, keep_blank_values=True)
    request_id = new_uuid()
    set_request_id(request_id)
    set_request_client_ip(eni["PrivateIpAddress"])
    iam_evaluator.pin_request_origin(eni["PrivateIpAddress"], ep is not None)
    if app.AUTH:
        iam_evaluator.pin_signed_request(method, raw_path, params, scope["headers"])
    if ep is None:
        # Metadata requests have no body. HTTP/2 can send one without announcing it, so look before reading it all.
        message = await receive()
        if message["type"] != "http.request" or message.get("body") or message.get("more_body"):
            await app._send_if_handled(send, DENIED)
            return
        body = b""
    else:
        body = await app._read_request_body(receive, method, headers)
    if current():
        if ep is None:
            response = await _metadata(task, method, path, headers)
        else:
            headers["x-forwarded-proto"] = "https"
            token = iam_evaluator.request_endpoint.set(ep)
            try:
                response = await _route(ep, method, path, headers, body, params, request_id, raw_path, query, sni, receive)
            finally:
                iam_evaluator.request_endpoint.reset(token)
    # Hypercorn drains between ASGI messages. One large message would copy
    # an entire object into the TLS transport before the first drain.
    async def bounded_send(message):
        data = message.get("body", b"")
        if len(data) <= 65536:
            return await send(message)
        for offset in range(0, len(data), 65536):
            more = offset + 65536 < len(data) or message.get("more_body", False)
            await send(dict(message, body=data[offset:offset + 65536], more_body=more))

    await app._send_if_handled(bounded_send, response or DENIED, receive, head=method == "HEAD")
