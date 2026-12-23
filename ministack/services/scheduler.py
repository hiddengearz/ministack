# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
# Copies or substantial portions, including AI-assisted ports or rewrites, must retain this notice (see LICENSE).
"""
EventBridge Scheduler Service Emulator.
REST/JSON protocol — /schedules/* and /schedule-groups/* paths.

Supports:
  Schedules:  CreateSchedule, GetSchedule, ListSchedules,
              UpdateSchedule, DeleteSchedule
  Groups:     CreateScheduleGroup, GetScheduleGroup,
              ListScheduleGroups, DeleteScheduleGroup
  Tags:       TagResource, UntagResource, ListTagsForResource
"""

import contextvars
import copy
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timezone
from urllib.parse import unquote

from ministack.core.arn import ArnParseError, parse_arn
from ministack.core.responses import (
    AccountRegionScopedDict,
    AccountScopedDict,
    get_account_id,
    get_region,
    new_uuid,
    request_scope,
    set_request_account_id,
    set_request_region,
)

logger = logging.getLogger("scheduler")

REGION = os.environ.get("MINISTACK_REGION", "us-east-1")

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

_schedules = AccountRegionScopedDict()  # "group/name" -> schedule record
_schedule_groups = AccountRegionScopedDict()  # group_name -> group record
_tags = AccountScopedDict()  # ARN key embeds region; account scoping is sufficient.
_pending_retries = {}


def reset():
    _schedules.clear()
    _schedule_groups.clear()
    _tags.clear()
    _schedule_last_fired.clear()
    _pending_retries.clear()


def get_state():
    # Preserve scoped wrappers; casting to a plain dict drops account/region
    # metadata and would persist only the current request's resources. Both
    # wrapper types have JSON encoder hooks in core/persistence.
    return {
        "schedules": copy.deepcopy(_schedules),
        "schedule_groups": copy.deepcopy(_schedule_groups),
        "tags": copy.deepcopy(_tags),
        "last_fired": _last_fired_state(),
    }


def _last_fired_state():
    """The last runs that must survive a restart: without them a completed at() schedule runs again and a
    rate() schedule runs early. A cron() schedule starts over, so it does not make up for missed runs."""
    last_fired = AccountRegionScopedDict()
    for state_key, fired_at in list(_schedule_last_fired.items()):
        schedule = _schedules._data.get(state_key)
        if schedule and not schedule.get("ScheduleExpression", "").startswith("cron("):
            last_fired._data[state_key] = fired_at
    return last_fired


def load_persisted_state(data):
    return _restore_state(data)


def _restore_state(data):
    _schedules.update(data.get("schedules", {}))
    _schedule_groups.update(data.get("schedule_groups", {}))
    _tags.update(data.get("tags", {}))
    if "last_fired" in data:
        _schedule_last_fired.update(data["last_fired"]._data)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now():
    return time.time()


def _schedule_arn(group, name):
    return f"arn:aws:scheduler:{get_region()}:{get_account_id()}:schedule/{group}/{name}"


def _group_arn(name):
    return f"arn:aws:scheduler:{get_region()}:{get_account_id()}:schedule-group/{name}"


def _json_resp(status, body):
    return status, {"Content-Type": "application/json"}, json.dumps(body).encode()


def _error(status, code, message):
    return status, {"Content-Type": "application/json", "x-amzn-errortype": code}, json.dumps({"__type": code, "Message": message}).encode()


# EventBridgeParameters.Source pattern, as AWS names it in its validation message.
_EB_SOURCE_PATTERN = r"(?=[/\.\-_A-Za-z0-9]+)((?!aws\.).*)|(\$(\.[\w_-]+(\[(\d+|\*)\])*)*)"
# The same pattern for Python: AWS's "." stops at every Java line terminator.
_EB_SOURCE_RE = re.compile(
    r"(?=[/\.\-_A-Za-z0-9]+)((?!aws\.)[^\n\r\u0085\u2028\u2029]*)|(\$(\.[\w_-]+(\[(\d+|\*)\])*)*)",
    re.ASCII,
)


def _not_a_string_message(value):
    """AWS's SerializationException message for a string member sent as another JSON type."""
    if isinstance(value, bool):
        return f"{'TRUE' if value else 'FALSE'}_VALUE can not be converted to a String"
    if isinstance(value, (int, float)):
        return "NUMBER_VALUE can not be converted to a String"
    if isinstance(value, dict):
        return "Start of structure or map found where not expected."
    return "Start of list found where not expected"


_UNIVERSAL_PREFIX = "arn:aws:scheduler:::aws-sdk:"
# https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
_UNSUPPORTED_ACTIONS = (
    "get", "describe", "list", "poll", "receive", "search", "scan", "query", "select", "read",
    "lookup", "discover", "validate", "batchGet", "batchDescribe", "batchRead", "transactGet",
    "adminGet", "adminList", "testMigration", "retrieve", "testConnection", "translateDocument",
    "isAuthorized", "batchIsAuthorized", "invokeModel", "testMapping", "testParsing", "testState",
    "previewPrivacyImpact", "detectProfileObjectType", "requestSenderId", "checkNoPublicAccess",
    "checkDocumentAccess", "exportAutomatedReasoningPolicyVersion", "generateQuery", "countTokens",
    "autocomplete", "geocode", "reverseGeocode", "suggest", "calculateIsolines", "calculateRouteMatrix",
    "calculateRoutes", "optimizeWaypoints", "snapToRoads", "importPublicKey", "forecastGeofenceEvents",
    "translateKeyMaterial", "carrierLookup", "batchLookupUserUname", "introspectOAuth2TokenWithIAM",
    "checkIngestedDocumentAcl", "exportDictionaryEntries",
)


def _universal_target_error(target):
    arn = target.get("Arn") if isinstance(target, dict) else None
    if not isinstance(arn, str) or not arn.startswith(_UNIVERSAL_PREFIX):
        return None
    service, _, action = arn[len(_UNIVERSAL_PREFIX):].partition(":")
    try:
        params = json.loads(target.get("Input", "{}"))
    except (TypeError, ValueError):
        params = None
    if (not service or not target.get("RoleArn") or not re.fullmatch("[a-z][a-zA-Z0-9]*", action)
            or action.startswith(_UNSUPPORTED_ACTIONS) or not isinstance(params, dict)):
        return _error(400, "ValidationException",
                      "The input fails to satisfy the constraints specified by an AWS service.")


def _eventbridge_parameters_error(target):
    """AWS's error for a CreateSchedule or UpdateSchedule Target.EventBridgeParameters, or None.
    AWS reports a member of the wrong JSON type first, then aggregates validation errors,
    before any schedule or group lookup and for every target type."""
    params = target.get("EventBridgeParameters") if isinstance(target, dict) else None
    if params is None:
        return None
    if isinstance(params, list):
        return _error(400, "SerializationException", "Start of list found where not expected")
    if not isinstance(params, dict):
        return _error(400, "SerializationException", "Expected null")
    members = (("DetailType", "detailType", 128), ("Source", "source", 256))
    for member, _path, _max_len in members:
        value = params.get(member)
        if value is not None and not isinstance(value, str):
            return _error(400, "SerializationException", _not_a_string_message(value))
    errors = []
    for member, path, max_len in members:
        value = params.get(member)
        where = f"at 'target.eventBridgeParameters.{path}' failed to satisfy constraint"
        if value is None:
            errors.append(f"Value null {where}: Member must not be null")
            continue
        if member == "Source" and not _EB_SOURCE_RE.fullmatch(value):
            errors.append(f"Value '{value}' {where}: Member must satisfy regular expression pattern: "
                          f"{_EB_SOURCE_PATTERN}")
        if len(value) < 1:
            errors.append(f"Value '{value}' {where}: Member must have length greater than or equal to 1")
        elif len(value) > max_len:
            errors.append(f"Value '{value}' {where}: Member must have length less than or equal to {max_len}")
    if not errors:
        return None
    count = "1 validation error" if len(errors) == 1 else f"{len(errors)} validation errors"
    return _error(400, "ValidationException", f"{count} detected: " + "; ".join(errors))


def _ensure_default_group():
    """Ensure the 'default' group exists."""
    key = "default"
    if key not in _schedule_groups:
        _schedule_groups[key] = {
            "Arn": _group_arn("default"),
            "Name": "default",
            "State": "ACTIVE",
            "CreationDate": _now(),
            "LastModificationDate": _now(),
        }


def _tag_resource_arn(arn):
    try:
        spec = parse_arn(arn)
    except ArnParseError:
        return None, _error(400, "ValidationException", f"Invalid ResourceArn: {arn}")

    if (
        spec.partition != "aws"
        or spec.service != "scheduler"
        or spec.region != get_region()
        or spec.account_id != get_account_id()
    ):
        return None, _error(404, "ResourceNotFoundException", f"Resource {arn} does not exist.")

    parts = spec.resource.split("/")
    if len(parts) == 3 and parts[0] == "schedule":
        key = f"{parts[1]}/{parts[2]}"
        schedule = _schedules.get(key)
        if schedule and schedule.get("Arn") == arn:
            return schedule["Arn"], None
        return None, _error(404, "ResourceNotFoundException", f"Resource {arn} does not exist.")

    if len(parts) == 2 and parts[0] == "schedule-group":
        if parts[1] == "default":
            _ensure_default_group()
        group = _schedule_groups.get(parts[1])
        if group and group.get("Arn") == arn:
            return group["Arn"], None
        return None, _error(404, "ResourceNotFoundException", f"Resource {arn} does not exist.")

    return None, _error(404, "ResourceNotFoundException", f"Resource {arn} does not exist.")


# ---------------------------------------------------------------------------
# Schedules
# ---------------------------------------------------------------------------

# AWS refuses an at() value outside at(yyyy-mm-ddThh:mm:ss), such as a Z suffix or fractional seconds.
_AT_EXPRESSION_RE = re.compile(r"at\(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\)")


def _create_schedule(name, body):
    if invalid := _universal_target_error(body.get("Target")):
        return invalid
    _ensure_default_group()

    group = body.get("GroupName", "default")
    key = f"{group}/{name}"

    if key in _schedules:
        return _error(409, "ConflictException",
                       f"Schedule {name} already exists.")

    # Validate required fields
    if not body.get("ScheduleExpression"):
        return _error(400, "ValidationException",
                       "1 validation error detected: Value at 'scheduleExpression' failed to satisfy constraint.")
    expression = body["ScheduleExpression"]
    if expression.startswith("at(") and not _AT_EXPRESSION_RE.fullmatch(expression):
        return _error(400, "ValidationException", f"Invalid Schedule Expression {expression}.")
    if not body.get("FlexibleTimeWindow"):
        return _error(400, "ValidationException",
                       "1 validation error detected: Value at 'flexibleTimeWindow' failed to satisfy constraint.")
    if not body.get("Target"):
        return _error(400, "ValidationException",
                       "1 validation error detected: Value at 'target' failed to satisfy constraint.")

    target = body.get("Target", {})
    if not target.get("Arn") or not target.get("RoleArn"):
        return _error(400, "ValidationException",
                       "Target Arn and RoleArn are required.")

    # Validate group exists
    if group != "default" and group not in _schedule_groups:
        return _error(404, "ResourceNotFoundException",
                       f"Schedule group {group} does not exist.")

    now = _now()
    arn = _schedule_arn(group, name)

    # A deleted schedule may have left its last run behind under the same name.
    _schedule_last_fired.pop((get_account_id(), get_region(), key), None)
    _schedules[key] = {
        "Arn": arn,
        "Name": name,
        "GroupName": group,
        "ScheduleExpression": body["ScheduleExpression"],
        "ScheduleExpressionTimezone": body.get("ScheduleExpressionTimezone", "UTC"),
        "FlexibleTimeWindow": body["FlexibleTimeWindow"],
        "Target": target,
        "State": body.get("State", "ENABLED"),
        "ActionAfterCompletion": body.get("ActionAfterCompletion", "NONE"),
        "Description": body.get("Description", ""),
        "StartDate": body.get("StartDate"),
        "EndDate": body.get("EndDate"),
        "KmsKeyArn": body.get("KmsKeyArn"),
        "CreationDate": now,
        "LastModificationDate": now,
    }

    return _json_resp(200, {"ScheduleArn": arn})


def _forget_last_run_if_moved(key, old_expr, new_expr):
    """A schedule updated to another expression starts over, as a new one does. A cron() schedule counts
    from the update, so that a run due before the next tick is not missed."""
    if new_expr == old_expr:
        return
    state_key = (get_account_id(), get_region(), key)
    if new_expr.startswith("cron("):
        _schedule_last_fired[state_key] = _now()
    else:
        _schedule_last_fired.pop(state_key, None)


def _update_schedule(name, body):
    if invalid := _universal_target_error(body.get("Target")):
        return invalid
    group = body.get("GroupName", "default")
    key = f"{group}/{name}"

    if key not in _schedules:
        return _error(404, "ResourceNotFoundException",
                       f"Schedule {name} does not exist.")

    if not body.get("ScheduleExpression"):
        return _error(400, "ValidationException",
                       "1 validation error detected: Value at 'scheduleExpression' failed to satisfy constraint.")
    if not body.get("FlexibleTimeWindow"):
        return _error(400, "ValidationException",
                       "1 validation error detected: Value at 'flexibleTimeWindow' failed to satisfy constraint.")
    if not body.get("Target"):
        return _error(400, "ValidationException",
                       "1 validation error detected: Value at 'target' failed to satisfy constraint.")

    target = body.get("Target", {})
    existing = _schedules[key]
    arn = existing["Arn"]

    _forget_last_run_if_moved(key, existing["ScheduleExpression"], body["ScheduleExpression"])
    _schedules[key] = {
        "Arn": arn,
        "Name": name,
        "GroupName": group,
        "ScheduleExpression": body["ScheduleExpression"],
        "ScheduleExpressionTimezone": body.get("ScheduleExpressionTimezone", "UTC"),
        "FlexibleTimeWindow": body["FlexibleTimeWindow"],
        "Target": target,
        "State": body.get("State", "ENABLED"),
        "ActionAfterCompletion": body.get("ActionAfterCompletion", "NONE"),
        "Description": body.get("Description", ""),
        "StartDate": body.get("StartDate"),
        "EndDate": body.get("EndDate"),
        "KmsKeyArn": body.get("KmsKeyArn"),
        "CreationDate": existing["CreationDate"],
        "LastModificationDate": _now(),
    }

    return _json_resp(200, {"ScheduleArn": arn})


def _get_schedule(name, query):
    group = query.get("groupName", "default")
    key = f"{group}/{name}"

    sched = _schedules.get(key)
    if not sched:
        return _error(404, "ResourceNotFoundException",
                       f"Schedule {name} does not exist.")

    result = {k: v for k, v in sched.items() if v is not None}
    return _json_resp(200, result)


def _paged(query, key, items):
    try:
        start = max(int(query.get("NextToken") or 0), 0)
    except (TypeError, ValueError):
        start = 0
    try:
        end = start + int(query.get("MaxResults") or 100)
    except (TypeError, ValueError):
        end = start + 100
    body = {key: items[start:end]}
    if end < len(items):
        body["NextToken"] = str(end)
    return _json_resp(200, body)


def _list_schedules(query):
    _ensure_default_group()

    group_filter = query.get("ScheduleGroup")
    name_prefix = query.get("NamePrefix", "")
    state_filter = query.get("State")

    results = []
    for key, sched in _schedules.items():
        if group_filter and sched["GroupName"] != group_filter:
            continue
        if name_prefix and not sched["Name"].startswith(name_prefix):
            continue
        if state_filter and sched["State"] != state_filter:
            continue
        results.append({
            "Arn": sched["Arn"],
            "Name": sched["Name"],
            "GroupName": sched["GroupName"],
            "State": sched["State"],
            "CreationDate": sched["CreationDate"],
            "LastModificationDate": sched["LastModificationDate"],
            "Target": {"Arn": sched["Target"].get("Arn", "")},
        })

    return _paged(query, "Schedules", results)


def _delete_schedule(name, query):
    group = query.get("groupName", "default")
    key = f"{group}/{name}"

    if key not in _schedules:
        return _error(404, "ResourceNotFoundException",
                       f"Schedule {name} does not exist.")

    arn = _schedules[key]["Arn"]
    del _schedules[key]
    _tags.pop(arn, None)

    return _json_resp(200, {})


# ---------------------------------------------------------------------------
# Schedule Groups
# ---------------------------------------------------------------------------

def _create_schedule_group(name, body):
    _ensure_default_group()

    if name in _schedule_groups:
        return _error(409, "ConflictException",
                       f"Schedule group {name} already exists.")

    now = _now()
    arn = _group_arn(name)

    _schedule_groups[name] = {
        "Arn": arn,
        "Name": name,
        "State": "ACTIVE",
        "CreationDate": now,
        "LastModificationDate": now,
    }

    # Handle tags
    tags = body.get("Tags", [])
    if tags:
        _tags[arn] = {t["Key"]: t["Value"] for t in tags}

    return _json_resp(200, {"ScheduleGroupArn": arn})


def _get_schedule_group(name):
    _ensure_default_group()

    group = _schedule_groups.get(name)
    if not group:
        return _error(404, "ResourceNotFoundException",
                       f"Schedule group {name} does not exist.")

    return _json_resp(200, group)


def _list_schedule_groups(query):
    _ensure_default_group()

    name_prefix = query.get("NamePrefix", "")

    results = []
    for name, group in _schedule_groups.items():
        if name_prefix and not name.startswith(name_prefix):
            continue
        results.append(group)

    return _paged(query, "ScheduleGroups", results)


def _delete_schedule_group(name, query):
    if name == "default":
        return _error(400, "ValidationException",
                       "The default schedule group cannot be deleted.")

    if name not in _schedule_groups:
        return _error(404, "ResourceNotFoundException",
                       f"Schedule group {name} does not exist.")

    # Delete all schedules in this group
    keys_to_delete = [k for k, v in _schedules.items() if v["GroupName"] == name]
    for k in keys_to_delete:
        arn = _schedules[k]["Arn"]
        del _schedules[k]
        _tags.pop(arn, None)

    arn = _schedule_groups[name]["Arn"]
    del _schedule_groups[name]
    _tags.pop(arn, None)

    return _json_resp(200, {})


# ---------------------------------------------------------------------------
# Tags
# ---------------------------------------------------------------------------

def _tag_resource(arn, body):
    arn, err = _tag_resource_arn(arn)
    if err:
        return err
    tags = body.get("Tags", [])
    existing = _tags.get(arn, {})
    existing.update({t["Key"]: t["Value"] for t in tags})
    _tags[arn] = existing
    return _json_resp(200, {})


def _untag_resource(arn, query):
    arn, err = _tag_resource_arn(arn)
    if err:
        return err
    keys = query.get("TagKeys", [])
    if isinstance(keys, str):
        keys = [keys]
    existing = _tags.get(arn, {})
    for k in keys:
        existing.pop(k, None)
    if existing:
        _tags[arn] = existing
    else:
        _tags.pop(arn, None)
    return _json_resp(200, {})


def _list_tags(arn):
    arn, err = _tag_resource_arn(arn)
    if err:
        return err
    existing = _tags.get(arn, {})
    tags = [{"Key": k, "Value": v} for k, v in existing.items()]
    return _json_resp(200, {"Tags": tags})


# ---------------------------------------------------------------------------
# Request Router
# ---------------------------------------------------------------------------

async def handle_request(method, path, headers, body_bytes, query_params):
    try:
        body = json.loads(body_bytes) if body_bytes else {}
    except json.JSONDecodeError:
        body = {}

    query = {k: (v[0] if isinstance(v, list) else v) for k, v in query_params.items()}

    # Schedule routes: /schedules and /schedules/{name}
    m = re.fullmatch(r"/schedules/([A-Za-z0-9_.@-]+)", path)
    if m:
        name = m.group(1)
        if method in ("POST", "PUT"):
            invalid = _eventbridge_parameters_error(body.get("Target"))
            if invalid:
                return invalid
        if method == "POST":
            return _create_schedule(name, body)
        if method == "GET":
            return _get_schedule(name, query)
        if method == "PUT":
            return _update_schedule(name, body)
        if method == "DELETE":
            return _delete_schedule(name, query)

    if path == "/schedules" and method == "GET":
        return _list_schedules(query)

    # Schedule group routes: /schedule-groups and /schedule-groups/{name}
    m = re.fullmatch(r"/schedule-groups/([A-Za-z0-9_.@-]+)", path)
    if m:
        name = m.group(1)
        if method == "POST":
            return _create_schedule_group(name, body)
        if method == "GET":
            return _get_schedule_group(name)
        if method == "DELETE":
            return _delete_schedule_group(name, query)

    if path == "/schedule-groups" and method == "GET":
        return _list_schedule_groups(query)

    # Tags routes: /tags/{arn+}
    if path.startswith("/tags/"):
        arn = unquote(path[6:])  # Everything after /tags/
        if method == "GET":
            return _list_tags(arn)
        if method == "POST":
            return _tag_resource(arn, body)
        if method == "DELETE":
            return _untag_resource(arn, query)

    return _error(400, "ValidationException", f"No route for {method} {path}")


# ---------------------------------------------------------------------------
# Schedule firing (issue #958)
# ---------------------------------------------------------------------------
# A background sweep over ``_schedules`` that fires each due schedule's target,
# mirroring ``eventbridge._tick_scheduled_rules`` but over the Scheduler store
# and its single-``Target`` shape. Rate/cron parsing and target dispatch are
# reused from EventBridge so behavior matches the rules path exactly; the extras
# unique to Scheduler are handled here: ``at()`` one-time expressions,
# ``ActionAfterCompletion`` one-shot delete, ``State`` and ``StartDate``/``EndDate``.

_SCHEDULE_TICK_INTERVAL = 10  # seconds between sweeps
_schedule_last_fired: dict = {}  # (account_id, region, "group/name") -> epoch
_ticker_thread: "threading.Thread | None" = None


def _to_epoch(value):
    """StartDate/EndDate arrive as rest-json unix timestamps (numbers); tolerate
    ISO-8601 strings too. Returns a float epoch, or None."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _at_time_epoch(expr: str):
    """Parse an ``at(yyyy-mm-ddThh:mm:ss)`` one-time expression to a UTC epoch,
    or None when the expression is not an ``at()`` form."""
    m = re.match(r"^\s*at\((.+)\)\s*$", expr)
    if not m:
        return None
    try:
        dt = datetime.fromisoformat(m.group(1).strip())
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _is_event_bus_arn(arn):
    try:
        spec = parse_arn(arn)
    except ArnParseError:
        return False
    return spec.service == "events" and spec.resource.startswith("event-bus/")


def _call_sdk(arn, params, role_arn, group):
    from ministack import app
    from ministack.services import eventbridge, iam, stepfunctions, sts

    status = 0

    async def dispatch(method, path, headers, body, query):
        nonlocal status
        if isinstance(body, str):
            body = body.encode()
        if app.AUTH:
            role = iam._roles.get(role_arn.rsplit("/", 1)[-1])
            # AWS gives the schedule group's ARN as aws:SourceArn, not the schedule's.
            source = {"Arn": f"arn:aws:scheduler:{get_region()}:{get_account_id()}:schedule-group/{group}"}
            if (not role or role["Arn"] != role_arn
                    or not eventbridge._events_may_assume(role, source, "scheduler.amazonaws.com")):
                raise PermissionError(role_arn)
            principal, _ = sts._assumed_role_arn(role_arn, new_uuid())
            key = iam._gen_session_access_key()
            headers["x-amz-security-token"] = iam._gen_session_token()
            sts.register_session(key, {"Arn": principal, "SecretAccessKey": iam._gen_secret(),
                                       "SessionToken": headers["x-amz-security-token"]})
        else:
            key = get_account_id()
        try:
            service = headers["host"].split(".")[0]
            headers["authorization"] = (
                f"AWS4-HMAC-SHA256 Credential={key}/20260101/{get_region()}/{service}/aws4_request"
            )
            response = await app._dispatch_service_request(method, path, headers, body, query, new_uuid())
            status = response[0]
            return response
        finally:
            if app.AUTH:
                sts._sessions.pop(key, None)

    try:
        stepfunctions._invoke_aws_sdk_integration(arn, params, handler=dispatch)
    except stepfunctions._ExecutionError as exc:
        return exc.error, exc.cause, status in (408, 429) or status >= 500
    except Exception as exc:
        return type(exc).__name__, str(exc), False


def _timestamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fill_context(text, sched, scheduled, execution_id, attempt=1):
    """Replace the context attributes a target's Input can name:
    https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-schedule-context-attributes.html"""
    return (text.replace("<aws.scheduler.schedule-arn>", sched["Arn"])
            .replace("<aws.scheduler.scheduled-time>", _timestamp(scheduled))
            .replace("<aws.scheduler.execution-id>", execution_id)
            .replace("<aws.scheduler.attempt-number>", str(attempt)))


def _invoke_universal(sched, scheduled, started, attempt=1):
    target = sched["Target"]
    arn = target["Arn"]
    execution_id = new_uuid().replace("-", "")[:16]
    timestamp = _timestamp(scheduled)
    payload = _fill_context(target.get("Input", "{}"), sched, scheduled, execution_id, attempt)
    failure = _call_sdk(arn, json.loads(payload), target["RoleArn"], sched["GroupName"])
    if not failure:
        return
    code, message, retryable = failure
    logger.warning("Scheduler invocation failed for %s on %s: %s %s", arn, sched["Arn"], code, message)
    attributes = {"ERROR_CODE": code, "ERROR_MESSAGE": message, "EXECUTION_ID": execution_id,
                  "SCHEDULED_TIME": timestamp, "SCHEDULE_ARN": sched["Arn"], "TARGET_ARN": arn,
                  "RETRY_ATTEMPTS": str(attempt - 1), "IS_PAYLOAD_TRUNCATED": "false"}
    if retryable:
        policy = target.get("RetryPolicy") or {}
        due = time.time() + _SCHEDULE_TICK_INTERVAL * 2 ** (attempt - 1)
        if attempt > policy.get("MaximumRetryAttempts", 185):
            attributes["EXHAUSTED_RETRY_CONDITION"] = "MaximumRetryAttempts"
        elif due > started + policy.get("MaximumEventAgeInSeconds", 86400):
            attributes["EXHAUSTED_RETRY_CONDITION"] = "MaximumEventAgeInSeconds"
        else:
            _pending_retries[execution_id] = (due, sched, scheduled, started, attempt + 1)
            return
    dlq = (target.get("DeadLetterConfig") or {}).get("Arn")
    if dlq:
        from ministack.services import sqs

        queue = sqs._queue_by_arn(dlq)
        if not queue or _call_sdk(_UNIVERSAL_PREFIX + "sqs:sendMessage", {
            "QueueUrl": queue["url"], "MessageBody": payload,
            "MessageAttributes": {k: {"DataType": "String", "StringValue": v} for k, v in attributes.items()},
        }, target["RoleArn"], sched["GroupName"]):
            logger.warning("Scheduler delivery to dead-letter queue %s failed", dlq)


def _delete_completed(state_key, sched):
    if _schedules._data.get(state_key) is sched:
        _schedules._data.pop(state_key, None)
        _schedule_last_fired.pop(state_key, None)


def _run_universal(sched, scheduled, started, attempt, delete_key):
    try:
        _invoke_universal(sched, scheduled, started, attempt)
    except Exception:
        logger.exception("Scheduler dispatch error for %s", sched["Arn"])
    if delete_key:
        _delete_completed(delete_key, sched)


def _start_universal(sched, scheduled, started, attempt=1, delete_key=None):
    """Call the target on its own thread, so that a slow one doesn't hold up the other schedules.
    With *delete_key*, the schedule is deleted once the call returns."""
    threading.Thread(target=contextvars.copy_context().run,
                     args=(_run_universal, sched, scheduled, started, attempt, delete_key),
                     daemon=True, name="ministack-scheduler-target").start()


def _tick_schedules():
    """Fire every ENABLED schedule that is due, honoring State, Start/EndDate,
    at()/rate()/cron() expressions and ActionAfterCompletion one-shot delete."""
    from ministack.services import eventbridge as _eb

    now = time.time()
    now_dt = datetime.fromtimestamp(now, tz=timezone.utc)
    previous_account = get_account_id()
    previous_region = get_region()
    try:
        for execution_id, (due, sched, scheduled, started, attempt) in list(_pending_retries.items()):
            if due <= now and _pending_retries.pop(execution_id, None):
                scope = parse_arn(sched["Arn"])
                with request_scope(scope.account_id, scope.region):
                    _start_universal(sched, scheduled, started, attempt)
        for state_key, sched in list(_schedules._data.items()):
            account_id, region, key = state_key
            if sched.get("State") != "ENABLED":
                continue
            end = _to_epoch(sched.get("EndDate"))
            if end is not None and now > end:
                # A recurring schedule past its EndDate has "completed".
                if sched.get("ActionAfterCompletion") == "DELETE":
                    _schedules._data.pop(state_key, None)
                    _schedule_last_fired.pop(state_key, None)
                continue
            start = _to_epoch(sched.get("StartDate"))
            if start is not None and now < start:
                continue

            expr = sched.get("ScheduleExpression", "")
            one_shot = False
            scheduled = now

            at_epoch = _at_time_epoch(expr)
            if at_epoch is not None:
                # One-time at(): fire once when the moment has passed.
                if now < at_epoch or state_key in _schedule_last_fired:
                    continue
                one_shot = True
                scheduled = at_epoch
            else:
                interval = _eb._parse_rate_seconds(expr)
                if interval is not None:
                    if not 0 < interval < 1e11:
                        continue  # zero, or longer than a clock can hold: one bad rate must not stop the sweep
                    # rate(): first run at the StartDate, or right away without one,
                    # then one interval after the last run was due.
                    last_fired = _schedule_last_fired.get(state_key)
                    if last_fired is not None and now - last_fired < interval:
                        continue
                    origin = last_fired
                    # AWS runs a schedule saved after its StartDate as if it had none.
                    if origin is None and start is not None and start > sched.get("LastModificationDate", 0):
                        origin = start
                    if origin is not None:
                        scheduled = now - (now - origin) % interval
                else:
                    fields = _eb._parse_cron_fields(expr)
                    if fields is None:
                        continue  # unsupported / unparseable expression
                    # cron(): fire once per scheduled occurrence.
                    if state_key not in _schedule_last_fired:
                        _schedule_last_fired[state_key] = now
                        continue
                    last_dt = datetime.fromtimestamp(_schedule_last_fired[state_key], tz=timezone.utc)
                    next_fire = _eb._cron_next_fire(fields, last_dt)
                    if next_fire is None or now_dt < next_fire:
                        continue
                    scheduled = next_fire.timestamp()

            _schedule_last_fired[state_key] = scheduled if expr.startswith("rate(") else now
            target = sched.get("Target") or {}
            if not target.get("Arn"):
                continue
            # Fire under the schedule's own account and region so target dispatch
            # observes the same request scope as the schedule resource.
            set_request_account_id(account_id)
            set_request_region(region)
            event = {
                "EventId": new_uuid(),
                "Source": "aws.scheduler",
                "DetailType": "Scheduled Event",
                "Detail": "{}",
                "Time": now,
                "Resources": [sched.get("Arn", "")],
                "Account": account_id,
                "Region": get_region(),
            }
            # A templated PutEvents target publishes with its own Source and DetailType
            # and no resources; without EventBridgeParameters AWS publishes nothing.
            eb_params = target.get("EventBridgeParameters") or {}
            publish = True
            if _is_event_bus_arn(target["Arn"]):
                publish = bool(eb_params)
                event["Resources"] = []
            if eb_params.get("Source"):
                event["Source"] = eb_params["Source"]
            if eb_params.get("DetailType"):
                event["DetailType"] = eb_params["DetailType"]
            universal = str(target["Arn"]).startswith(_UNIVERSAL_PREFIX)
            delete = one_shot and sched.get("ActionAfterCompletion") == "DELETE"
            try:
                if universal:
                    _start_universal(sched, scheduled, now, delete_key=state_key if delete else None)
                elif publish:
                    if target.get("Input"):
                        execution_id = new_uuid().replace("-", "")[:16]
                        target = {**target, "Input": _fill_context(target["Input"], sched, scheduled, execution_id)}
                    _eb._invoke_target(target, event, sched, from_rule=False)
            except Exception:
                logger.exception(
                    "Scheduler dispatch error for %s (account %s, region %s)",
                    key,
                    account_id,
                    region,
                )

            # ActionAfterCompletion=DELETE on a one-time at() schedule: remove after
            # firing. Recurring DELETE schedules "complete" at EndDate (handled above);
            # at() with NONE stays but never refires (guarded by _schedule_last_fired).
            # A universal target's schedule is deleted by the thread that calls it.
            if delete and not universal:
                _delete_completed(state_key, sched)
    finally:
        set_request_account_id(previous_account)
        set_request_region(previous_region)


def _ticker_loop():
    while True:
        time.sleep(_SCHEDULE_TICK_INTERVAL)
        try:
            _tick_schedules()
        except Exception:
            logger.exception("Scheduler ticker error")


def start_scheduler() -> None:
    """Start the schedule-firing daemon (idempotent). Wired from the gateway
    lifespan.startup, mirroring ``eventbridge.start_scheduler``."""
    global _ticker_thread
    if _ticker_thread is not None and _ticker_thread.is_alive():
        return
    _ticker_thread = threading.Thread(
        target=_ticker_loop, daemon=True, name="evb-scheduler-ticker"
    )
    _ticker_thread.start()
