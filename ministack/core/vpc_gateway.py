# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""Restricted ASGI entry point. Never passes through admin or fallback routes."""
from functools import lru_cache
from urllib.parse import parse_qs

from ministack.core import iam_evaluator, vpc_dns, vpc_endpoints
from ministack.core.responses import get_account_id, get_region, new_uuid, set_request_client_ip, set_request_id
from ministack.core.router import extract_access_key_id
from ministack.core.sigv4 import decode_header_value

DENIED = (403, {}, b"Forbidden")


async def _metadata(task, method, path):
    from ministack.services import ecs_metadata, imds

    if method != "GET" or not task:
        return DENIED
    credential = task.get("_credentials_id")
    if credential and path == f"/v2/credentials/{credential}":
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


# Services whose handler can read a form body, and the target header with which it reads JSON instead.
_FORM_SERVICES = {"ec2": None, "sns": None, "sqs": "AmazonSQS.", "sts": "AWSSecurityTokenServiceV20110615.",
                  "monitoring": "GraniteServiceVersion20100801."}


def _one_reading(service, headers, body, query, params):
    """Whether a query-protocol request has one meaning. Handlers merge the query string and the body in
    different orders, so a parameter in both, or a body the policy check did not read, is refused."""
    target, kind = headers.get("x-amz-target"), headers.get("content-type", "")
    if target:
        prefix = _FORM_SERVICES.get(service, "")
        # Without its own prefix and a JSON type, a handler can fall back to the form body.
        return prefix == "" or bool(prefix) and target.startswith(prefix) and kind.startswith("application/x-amz-json")
    form = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True) if body else {}
    if "Action" not in query and "Action" not in form:
        return True
    if "cbor" in kind or "cbor" in headers.get("smithy-protocol", ""):
        return False
    return not form.keys() & query.keys() and {**form, **query} == params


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
    "s3:ListAllMyBuckets", "logs:DescribeLogGroups", "logs:DescribeResourcePolicies",
    "ecr:GetAuthorizationToken", "ecr:DescribeRepositories", "sts:GetCallerIdentity",
    "codeartifact:ListDomains", "codeartifact:ListRepositories", "sqs:ListQueues",
    "sns:ListTopics", "kms:ListKeys", "lambda:ListFunctions", "secretsmanager:ListSecrets",
    "ssm:DescribeParameters", "kinesis:ListStreams", "events:ListEventBuses",
    "cloudwatch:PutMetricData", "cloudwatch:ListMetrics",
}


@lru_cache(maxsize=32)
def _operations(service):
    from ministack.core.iam_actions import _load_botocore_model
    model = _load_botocore_model("cloudwatch" if service == "monitoring" else service)
    return frozenset((model or {}).get("operations", {}))


def service_allowed(service, method, path, headers, body, params, query=None):
    from ministack.core import iam_actions as actions
    from ministack.services import s3

    doc = (iam_evaluator.request_endpoint.get() or {}).get("PolicyDocument")
    if doc is None or doc == "":
        return True
    if headers.get("x-amz-target") and "Action" in params:
        return False
    if service not in ("s3", "lambda", "codeartifact") and not _one_reading(service, headers, body, query or {}, params):
        return False
    action = actions.extract_iam_action(service, method, path, headers, body, params)
    # Query and JSON operation names originate on the wire. REST actions
    # already come from method/path mappings and can differ from SDK names.
    if not action or (service not in ("s3", "lambda") and action.partition(":")[2] not in _operations(service)):
        return False
    region, account = get_region(), get_account_id()
    resource = actions.extract_resource_arn(service, method, path, headers, body, params, region, account)
    if action == "codeartifact:GetAuthorizationToken":
        domain = actions._query_param(params, "domain")
        resource = f"arn:aws:codeartifact:{region}:{account}:domain/{domain}" if domain else None
    if action == "codeartifact:GetRepositoryEndpoint" and ":repository/" not in resource:
        return False
    if resource == "*" and action not in _GLOBAL and not action.startswith("ec2:Describe"):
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
    elif service == "ssm":
        checks.extend((action, arn) for arn in actions.ssm_parameter_arns(action.split(":")[1], body, region, account))
    elif service == "events":
        checks.extend((action, arn) for arn in actions.eventbridge_resource_arns(body, region, account))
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


async def _route(ep, method, path, headers, body, params, request_id, raw_path, query, sni):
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
    if service in ("logs", "ecr.api"):
        if path != "/" or method != "POST" or not headers.get("x-amz-target"):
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
        if app.AUTH and not key:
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
            return codeartifact.package_request(method, host, path, headers, doc)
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
    body = await app._read_request_body(receive, method, headers)
    if current():
        if ep is None:
            response = await _metadata(task, method, path)
        else:
            headers["x-forwarded-proto"] = "https"
            token = iam_evaluator.request_endpoint.set(ep)
            try:
                response = await _route(ep, method, path, headers, body, params, request_id, raw_path, query, sni)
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
