# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
# Copies or substantial portions, including AI-assisted ports or rewrites, must retain this notice (see LICENSE).
"""Amazon Bedrock AgentCore emulator.

Covers the two AgentCore services, which both sign as ``bedrock-agentcore``:

  * ``bedrock-agentcore-control`` (rest-json) — agent runtime + endpoint control
    plane: CreateAgentRuntime, GetAgentRuntime, ListAgentRuntimes,
    UpdateAgentRuntime, DeleteAgentRuntime, ListAgentRuntimeVersions,
    CreateAgentRuntimeEndpoint, GetAgentRuntimeEndpoint,
    ListAgentRuntimeEndpoints, UpdateAgentRuntimeEndpoint,
    DeleteAgentRuntimeEndpoint, PutResourcePolicy, GetResourcePolicy,
    DeleteResourcePolicy.
  * ``bedrock-agentcore`` (rest-json) — data plane: InvokeAgentRuntime,
    Code Interpreter sessions (StartCodeInterpreterSession,
    GetCodeInterpreterSession, ListCodeInterpreterSessions,
    StopCodeInterpreterSession, InvokeCodeInterpreter with writeFiles,
    startCommandExecution, getTask and stopTask), and
    the short-term/long-term Memory data plane: CreateEvent, GetEvent,
    ListEvents, DeleteEvent, ListActors, ListSessions,
    BatchCreateMemoryRecords, BatchUpdateMemoryRecords,
    BatchDeleteMemoryRecords, GetMemoryRecord, ListMemoryRecords,
    DeleteMemoryRecord, RetrieveMemoryRecords, StartMemoryExtractionJob,
    ListMemoryExtractionJobs.

Memory notes: events are recorded verbatim per (actor, session) with branch
and metadata filtering; extraction behind memory strategies does not run (the
control plane records strategies only), so long-term records exist only where
BatchCreateMemoryRecords puts them. RetrieveMemoryRecords has no embeddings
here: it scores records by the fraction of the search query's lowercase word
tokens present in the record text, drops zero-overlap records, and orders by
score.

Deterministic and stateful: resources provision instantly (``READY``) and
InvokeAgentRuntime returns a deterministic echo response, so teams can test
runtime lifecycle, endpoint wiring, resource-policy authorization, and Invoke
request/response contracts locally without live AWS.

Shapes, HTTP methods, URIs, ARN/ID patterns, and status enums are verified
against botocore ``bedrock-agentcore-control`` / ``bedrock-agentcore``
service-2.json.
"""
import asyncio
import base64
import copy
import datetime
import http.client
import io
import json
import logging
import os
import re
import secrets
import socket
import string
import tarfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import unquote

from ministack.core import container_reaper, emulated_hosts, vpc_network, vpc_service
from ministack.core.iam_actions import agentcore_qualifier, agentcore_runtime_route
from ministack.core.responses import (
    AccountRegionScopedDict,
    StreamingResponse,
    apply_image_prefix,
    error_response_json,
    get_account_id,
    get_region,
    json_response,
    new_uuid,
    now_iso,
    request_scope,
)

logger = logging.getLogger("bedrock_agentcore")

# ---------------------------------------------------------------------------
# State (account + region scoped)
# ---------------------------------------------------------------------------

_runtimes = AccountRegionScopedDict()    # agentRuntimeId -> runtime record
_endpoints = AccountRegionScopedDict()   # agentRuntimeId -> {endpointName -> endpoint record}
_resource_policies = AccountRegionScopedDict()  # resource ARN -> policy string
_code_interpreters = AccountRegionScopedDict()  # codeInterpreterId -> code interpreter record
_memories = AccountRegionScopedDict()    # memoryId -> memory record
_memory_events = AccountRegionScopedDict()   # memoryId -> {actorId -> {sessionId -> session}}
_memory_records = AccountRegionScopedDict()  # memoryId -> {memoryRecordId -> record}
_containers = {}  # (account, region, runtime id, version, session id or "") -> Docker container
_session_storage = {}  # container key -> [Docker volume, when the session was last called]
_ci_sessions = AccountRegionScopedDict()  # code interpreter sessionId -> session record
_ci_containers = {}  # (account, region, code interpreter session id) -> Docker container
_ci_tasks = {}  # (account, region, code interpreter session id) -> {taskId -> command task}
_container_lock = threading.RLock()


def _live_container_ids():
    """Running runtimes and code interpreter sessions; any other stopped agentcore container is the reaper's."""
    containers = list(_containers.values()) + list(_ci_containers.values())
    return {getattr(c, "id", None) for c in containers} - {None}


container_reaper.register_live_ids("agentcore", _live_container_ids)

# AgentRuntimeName / EndpointName: start with a letter, then letters/digits/_,
# up to 48 chars total (botocore pattern ^[a-zA-Z][a-zA-Z0-9_]{0,47}$).
_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,47}$")


def get_state():
    return copy.deepcopy({
        "runtimes": _runtimes,
        "endpoints": _endpoints,
        "resourcePolicies": _resource_policies,
        "codeInterpreters": _code_interpreters,
        "memories": _memories,
        "memoryEvents": _memory_events,
        "memoryRecords": _memory_records,
        "codeInterpreterSessions": _ci_sessions,
    })


def load_persisted_state(data):
    return _restore_state(data)


def _restore_state(data):
    if not data:
        return
    _runtimes.clear()
    _endpoints.clear()
    _resource_policies.clear()
    _code_interpreters.clear()
    _memories.clear()
    _memory_events.clear()
    _memory_records.clear()
    _runtimes.update(data.get("runtimes", {}))
    _endpoints.update(data.get("endpoints", {}))
    _resource_policies.update(data.get("resourcePolicies", {}))
    _code_interpreters.update(data.get("codeInterpreters", {}))
    _memories.update(data.get("memories", {}))
    _memory_events.update(data.get("memoryEvents", {}))
    _memory_records.update(data.get("memoryRecords", {}))
    _restore_code_interpreter_sessions(data.get("codeInterpreterSessions", {}))
    _migrate_legacy_arns()
    # Backfill one snapshot for state written before version history existed.
    for runtime in _runtimes._data.values():
        if not runtime.get("_versions"):
            runtime["_versions"] = {
                runtime.get("agentRuntimeVersion", "1"): _version_snapshot(runtime)
            }


def _restore_code_interpreter_sessions(saved):
    """A session's container does not outlive the process, so a restored session is over."""
    with _container_lock:
        for container in _ci_containers.values():
            _ci_remove(container)
        _ci_containers.clear()
        _ci_tasks.clear()
        _ci_sessions.clear()
        _ci_sessions.update(saved)
        for record in _ci_sessions.all_values():
            if record.get("status") == "READY":
                record["status"] = "TERMINATED"
                record["lastUpdatedAt"] = now_iso()


def _migrate_legacy_arns():
    """State saved before runtimes had AWS-shaped ARNs (``agent/{uuid}:{version}``)."""
    for key, runtime in list(_runtimes._data.items()):
        old = runtime.get("agentRuntimeArn", "")
        if ":agent/" not in old:
            continue
        account_id, region = key[0], key[1]
        new = f"arn:aws:bedrock-agentcore:{region}:{account_id}:runtime/{runtime['agentRuntimeId']}"
        runtime["agentRuntimeArn"] = new
        runtime.pop("_uuid", None)
        endpoints = _endpoints.get_scoped(account_id, region, runtime["agentRuntimeId"]) or {}
        for name, endpoint in endpoints.items():
            endpoint["agentRuntimeArn"] = new
            endpoint["agentRuntimeEndpointArn"] = _endpoint_arn(new, name)
        if "DEFAULT" not in endpoints:
            with request_scope(account_id, region):
                endpoints["DEFAULT"] = _endpoint_record(runtime, "DEFAULT", runtime["agentRuntimeVersion"])
            _endpoints.set_scoped(account_id, region, runtime["agentRuntimeId"], endpoints)




def reset():
    with _container_lock:
        for container in _containers.values():
            _remove_container(container)
        for container in _ci_containers.values():
            _ci_remove(container)
        _containers.clear()
        for key in list(_session_storage):
            _remove_session_storage(key)
        _ci_containers.clear()
        _ci_tasks.clear()
    _ci_sessions.clear()
    _runtimes.clear()
    _endpoints.clear()
    _resource_policies.clear()
    _code_interpreters.clear()
    _memories.clear()
    _memory_events.clear()
    _memory_records.clear()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _rand_suffix() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(10))


def _resource_id(name: str) -> str:
    # botocore pattern: [a-zA-Z][a-zA-Z0-9_]{0,99}-[a-zA-Z0-9]{10}
    return f"{name}-{_rand_suffix()}"


def _runtime_arn(runtime_id: str) -> str:
    return f"arn:aws:bedrock-agentcore:{get_region()}:{get_account_id()}:runtime/{runtime_id}"


def _endpoint_arn(runtime_arn: str, name: str) -> str:
    return f"{runtime_arn}/runtime-endpoint/{name}"


def _endpoint_record(runtime, name, version, description=""):
    now = now_iso()
    return {
        "name": name,
        "id": _resource_id(name),
        "agentRuntimeEndpointArn": _endpoint_arn(runtime["agentRuntimeArn"], name),
        "agentRuntimeArn": runtime["agentRuntimeArn"],
        "targetVersion": version,
        "liveVersion": version,
        "status": "READY",
        "description": description,
        "createdAt": now,
        "lastUpdatedAt": now,
    }


def _arn_owner(resource_arn: str) -> tuple[str, str] | None:
    """Return the account and region encoded in an ARN."""
    parts = resource_arn.split(":")
    if len(parts) < 6 or parts[0] != "arn" or not parts[3] or not parts[4]:
        return None
    return parts[4], parts[3]


def _resource_exists(resource_arn: str, account_id: str, region: str) -> bool:
    """Whether a Runtime or Endpoint with this exact ARN exists."""
    if any(r.get("agentRuntimeArn") == resource_arn
           for r in _runtimes.values_scoped(account_id, region)):
        return True
    for endpoints in _endpoints.values_scoped(account_id, region):
        if any(e.get("agentRuntimeEndpointArn") == resource_arn
               for e in endpoints.values()):
            return True
    return False


def _policy_validation(resource_arn: str, policy: str) -> str | None:
    """Validate AgentCore's resource-policy-specific constraints."""
    from ministack.core.iam_evaluator import validate_policy_document

    if len(policy) > 20_480:
        return "policy exceeds the maximum length of 20480 characters"
    error = validate_policy_document(policy)
    if error:
        return error
    try:
        document = json.loads(policy)
    except json.JSONDecodeError:
        return "Policy document is not valid JSON"
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for index, statement in enumerate(statements):
        if "Principal" not in statement:
            return f"Statement {index} must contain a Principal element"
        if "NotPrincipal" in statement:
            return "NotPrincipal is not supported by MiniStack AgentCore policies"
        resources = statement.get("Resource")
        if isinstance(resources, str):
            resources = [resources]
        if not isinstance(resources, list) or resources != [resource_arn]:
            return (
                f"Statement {index} Resource must contain exactly "
                f"{resource_arn}"
            )
    return None


def _put_resource_policy(resource_arn: str, body):
    data = _parse_body(body)
    policy = data.get("policy")
    owner = _arn_owner(resource_arn)
    if not isinstance(policy, str) or not policy:
        return _validation("policy is required")
    if owner is None:
        return _validation("resourceArn must be a valid ARN")
    account_id, region = owner
    if not _resource_exists(resource_arn, account_id, region):
        return _not_found(f"Resource {resource_arn} not found")
    error = _policy_validation(resource_arn, policy)
    if error:
        return _validation(error)
    _resource_policies.set_scoped(account_id, region, resource_arn, policy)
    return json_response({"policy": policy}, status=201)


def _get_resource_policy(resource_arn: str):
    owner = _arn_owner(resource_arn)
    if owner is None:
        return _validation("resourceArn must be a valid ARN")
    if not _resource_exists(resource_arn, *owner):
        return _not_found(f"Resource {resource_arn} not found")
    policy = _resource_policies.get_scoped(*owner, resource_arn)
    if policy is None:
        return _not_found(f"Resource policy for {resource_arn} not found")
    return json_response({"policy": policy})


def _delete_resource_policy(resource_arn: str):
    owner = _arn_owner(resource_arn)
    if owner is None:
        return _validation("resourceArn must be a valid ARN")
    if not _resource_exists(resource_arn, *owner):
        return _not_found(f"Resource {resource_arn} not found")
    deleted = _resource_policies.pop_scoped(*owner, resource_arn, None)
    if deleted is None:
        return _not_found(f"Resource policy for {resource_arn} not found")
    return 204, {"Content-Type": "application/json"}, b""


def _workload_identity_arn(name: str) -> str:
    return (f"arn:aws:bedrock-agentcore:{get_region()}:{get_account_id()}:"
            f"workload-identity-directory/default/workload-identity/{name}")


def _iso(value):
    """Every timestamp this service answers is the model's DateTimestamp, which
    carries timestampFormat iso8601 -- an RFC 3339 string, not an epoch number.
    Records persisted before this took epoch floats, so those are converted on
    the way out."""
    if isinstance(value, (int, float)):
        return (datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
                .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z")
    return value


def _validation(message: str):
    return error_response_json("ValidationException", message, 400)


def _runtime_not_found(runtime_id):
    return _not_found(f"Agent '{runtime_id}' was not found. Please check the agent ID and try again.")


def _not_found(message: str):
    return error_response_json("ResourceNotFoundException", message, 404)


def _conflict(message: str):
    return error_response_json("ConflictException", message, 409)


def _parse_body(body) -> dict:
    if not body:
        return {}
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return {}


def _agentcore_query_value(query_params, key, default=None):
    value = (query_params or {}).get(key, default)
    if isinstance(value, list):
        return value[0] if value else default
    return value


def _paginate_agentcore_results(items, query_params):
    raw_limit = _agentcore_query_value(query_params, "maxResults", "10")
    try:
        limit = int(raw_limit)
    except (TypeError, ValueError):
        return None, _validation("maxResults must be an integer from 1 to 100")
    if not 1 <= limit <= 100:
        return None, _validation("maxResults must be an integer from 1 to 100")

    token = _agentcore_query_value(query_params, "nextToken")
    offset = 0
    if token is not None:
        if not isinstance(token, str) or not token or len(token) > 2048:
            return None, _validation("nextToken is invalid")
        try:
            padded = token + "=" * (-len(token) % 4)
            token_bytes = base64.b64decode(
                padded.encode(), altchars=b"-_", validate=True
            )
            offset = int(token_bytes.decode())
            if offset < 0:
                raise ValueError
        except (ValueError, TypeError, base64.binascii.Error):
            return None, _validation("nextToken is invalid")

    page = {"items": items[offset:offset + limit]}
    if offset + limit < len(items):
        page["nextToken"] = base64.urlsafe_b64encode(
            str(offset + limit).encode()
        ).decode().rstrip("=")
    return page, None


def _memory_arn(memory_id):
    return (f"arn:aws:bedrock-agentcore:{get_region()}:{get_account_id()}:"
            f"memory/{memory_id}")


def _memory_public_record(record):
    return {key: copy.deepcopy(value) for key, value in record.items()
            if not key.startswith("_")}


_MEMORY_ID_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")

# MemoryStrategyInput union member -> MemoryStrategyType.
_MEMORY_STRATEGY_TYPES = {
    "semanticMemoryStrategy": "SEMANTIC",
    "summaryMemoryStrategy": "SUMMARIZATION",
    "userPreferenceMemoryStrategy": "USER_PREFERENCE",
    "customMemoryStrategy": "CUSTOM",
    "episodicMemoryStrategy": "EPISODIC",
}


def _memory_strategies(inputs, now):
    """MemoryStrategy records for a MemoryStrategyInputList, or an error response."""
    if not isinstance(inputs, list):
        return None, _validation("memoryStrategies must be a list")
    strategies = []
    for item in inputs:
        members = [key for key in item if key in _MEMORY_STRATEGY_TYPES] if isinstance(item, dict) else []
        if len(members) != 1 or len(item) != 1:
            return None, _validation("Each memory strategy must set exactly one strategy type")
        spec = item[members[0]]
        name = spec.get("name") if isinstance(spec, dict) else None
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            return None, _validation("Memory strategy name is invalid")
        strategy = {
            "strategyId": _resource_id(name),
            "name": name,
            "type": _MEMORY_STRATEGY_TYPES[members[0]],
            "namespaces": copy.deepcopy(spec.get("namespaces", [])),
            "namespaceTemplates": copy.deepcopy(spec.get("namespaceTemplates", [])),
            "status": "ACTIVE",
            "createdAt": now,
            "updatedAt": now,
        }
        for field in ("description", "memoryRecordSchema"):
            if field in spec:
                strategy[field] = copy.deepcopy(spec[field])
        strategies.append(strategy)
    return strategies, None


def _modify_memory_strategies(record, changes, now):
    """Apply ModifyMemoryStrategies to a copy of the record's strategies."""
    if not isinstance(changes, dict):
        return None, _validation("memoryStrategies must be an object")
    strategies = copy.deepcopy(record.get("strategies", []))
    by_id = {strategy["strategyId"]: strategy for strategy in strategies}
    for item in changes.get("deleteMemoryStrategies") or []:
        strategy_id = (item or {}).get("memoryStrategyId")
        if strategy_id not in by_id:
            return None, _not_found(f"Memory strategy '{strategy_id}' not found")
        strategies.remove(by_id.pop(strategy_id))
    for item in changes.get("modifyMemoryStrategies") or []:
        strategy_id = (item or {}).get("memoryStrategyId")
        if strategy_id not in by_id:
            return None, _not_found(f"Memory strategy '{strategy_id}' not found")
        for field in ("description", "namespaces", "namespaceTemplates", "memoryRecordSchema"):
            if field in item:
                by_id[strategy_id][field] = copy.deepcopy(item[field])
        by_id[strategy_id]["updatedAt"] = now
    added, error = _memory_strategies(changes.get("addMemoryStrategies") or [], now)
    if error:
        return None, error
    return strategies + added, None


def _memory_page(items, data, default=20):
    query = {"maxResults": data.get("maxResults", default)}
    if "nextToken" in data:
        query["nextToken"] = data["nextToken"]
    return _paginate_agentcore_results(items, query)


def _create_memory(body):
    data = _parse_body(body)
    name = data.get("name")
    duration = data.get("eventExpiryDuration")
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        return _validation("name must start with a letter and contain only letters, digits, and underscores")
    if any(memory.get("name") == name for memory in _memories.values()):
        return _conflict(f"A memory with name '{name}' already exists")
    if not isinstance(duration, int) or isinstance(duration, bool) or not 3 <= duration <= 365:
        return _validation("eventExpiryDuration must be an integer from 3 to 365")
    tags = data.get("tags") or {}
    if not isinstance(tags, dict) or len(tags) > 50:
        return _validation("tags must be a map of at most 50 entries")
    now = int(time.time())
    # Strategies are recorded; no extraction runs behind them.
    strategies, error = _memory_strategies(data.get("memoryStrategies") or [], now)
    if error:
        return error

    memory_id = _resource_id(name)
    record = {
        "id": memory_id,
        "arn": _memory_arn(memory_id),
        "name": name,
        "eventExpiryDuration": duration,
        "status": "ACTIVE",
        "createdAt": now,
        "updatedAt": now,
        "strategies": strategies,
        "_tags": copy.deepcopy(tags),
    }
    for field in ("description", "encryptionKeyArn", "memoryExecutionRoleArn",
                  "indexedKeys", "namespaceKeys", "streamDeliveryResources"):
        if field in data:
            record[field] = copy.deepcopy(data[field])
    _memories[memory_id] = record

    response = _memory_public_record(record)
    response["status"] = "CREATING"
    return json_response({"memory": response}, 202)


def _get_memory(memory_id, query_params):
    record = _memories.get(memory_id)
    if record is None:
        return _not_found(f"Memory '{memory_id}' not found")
    view = _agentcore_query_value(query_params, "view", "full")
    if view not in ("full", "without_decryption"):
        return _validation("view must be 'full' or 'without_decryption'")
    return json_response({"memory": _memory_public_record(record)})


def _list_memories(body):
    data = _parse_body(body)
    items = [{key: record[key] for key in (
        "arn", "createdAt", "id", "status", "updatedAt"
    ) if key in record} for record in _memories.values()]
    page, error = _memory_page(items, data, default=10)
    if error:
        return error
    return json_response({
        "memories": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


def _update_memory(memory_id, body):
    record = _memories.get(memory_id)
    if record is None:
        return _not_found(f"Memory '{memory_id}' not found")
    data = _parse_body(body)
    now = int(time.time())
    if "eventExpiryDuration" in data:
        duration = data["eventExpiryDuration"]
        if not isinstance(duration, int) or isinstance(duration, bool) or not 3 <= duration <= 365:
            return _validation("eventExpiryDuration must be an integer from 3 to 365")
    if "memoryStrategies" in data:
        strategies, error = _modify_memory_strategies(record, data["memoryStrategies"], now)
        if error:
            return error
        record["strategies"] = strategies
    if "eventExpiryDuration" in data:
        record["eventExpiryDuration"] = data["eventExpiryDuration"]
    if "description" in data:
        record["description"] = data["description"]
    for field in ("memoryExecutionRoleArn", "namespaceKeys", "streamDeliveryResources"):
        if field in data:
            record[field] = copy.deepcopy(data[field])
    if data.get("addIndexedKeys"):
        existing = {item.get("key") for item in record.get("indexedKeys", [])}
        record.setdefault("indexedKeys", []).extend(
            copy.deepcopy(item) for item in data["addIndexedKeys"]
            if item.get("key") not in existing
        )
    record["updatedAt"] = now
    response = _memory_public_record(record)
    response["status"] = "UPDATING"
    return json_response({"memory": response}, 202)


def _delete_memory(memory_id):
    record = _memories.pop(memory_id, None)
    if record is None:
        return _not_found(f"Memory '{memory_id}' not found")
    _memory_events.pop(memory_id, None)
    _memory_records.pop(memory_id, None)
    return json_response({"memoryId": memory_id, "status": "DELETING"}, 202)


# ---------------------------------------------------------------------------
# Memory data plane (bedrock-agentcore)
# ---------------------------------------------------------------------------

_ACTOR_ID_RE = re.compile(
    r"[a-zA-Z0-9][a-zA-Z0-9-_/]*(?::[a-zA-Z0-9-_/]+)*[a-zA-Z0-9-_/]*")
_SESSION_ID_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-_]*")
_EVENT_ID_RE = re.compile(r"[0-9]+#[a-fA-F0-9]+")
_NAMESPACE_RE = re.compile(
    r"[a-zA-Z0-9/*][a-zA-Z0-9-_/*]*(?::[a-zA-Z0-9-_/*]+)*[a-zA-Z0-9-_/*]*")
_RECORD_ID_RE = re.compile(r"mem-[a-zA-Z0-9-_]*")
_REQUEST_ID_RE = re.compile(r"[a-zA-Z0-9_-]+")

_PAYLOAD_UNION_KEYS = ("conversational", "blob", "json")


def _mem_get(store, key, scope, default=None):
    return store.get_scoped(*scope, key, default) if scope else store.get(key, default)


def _mem_set(store, key, scope, value):
    if scope:
        store.set_scoped(*scope, key, value)
    else:
        store[key] = value


def _resolve_memory(raw_id):
    """(memory_id, owner_scope, error) for a path ``memoryId``.

    The path label accepts the bare id or the full resource ARN; with an ARN
    the memory and its data live under the ARN owner's account and region."""
    memory_id = unquote(raw_id)
    scope = None
    if ":memory/" in memory_id:
        scope = _arn_owner(memory_id)
        from ministack.app import AUTH
        if AUTH and scope and scope[0] != get_account_id():
            # Memory takes no resource policy, so no other account is granted.
            return None, None, error_response_json(
                "AccessDeniedException",
                f"User is not authorized to access memory {memory_id}", 403)
        memory_id = memory_id.rsplit(":memory/", 1)[1]
    if not _MEMORY_ID_RE.fullmatch(memory_id):
        return None, None, _validation(
            f"1 validation error detected: Value '{memory_id}' at 'memoryId' "
            f"failed to satisfy constraint: Member must satisfy regular "
            f"expression pattern: {_MEMORY_ID_RE.pattern}")
    record = (_memories.get_scoped(*scope, memory_id) if scope
              else _memories.get(memory_id))
    if record is None:
        return None, None, _not_found(f"Memory '{memory_id}' not found")
    return memory_id, scope, None


def _public_event(event):
    return {key: copy.deepcopy(value) for key, value in event.items()
            if not key.startswith("_")}


def _events_bucket(memory_id, scope):
    return _mem_get(_memory_events, memory_id, scope, {})


def _create_event(raw_memory_id, body):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    data = _parse_body(body)
    actor_id = data.get("actorId")
    if not isinstance(actor_id, str) or not _ACTOR_ID_RE.fullmatch(actor_id):
        return _validation(
            f"1 validation error detected: Value '{actor_id}' at 'actorId' "
            f"failed to satisfy constraint: Member must satisfy regular "
            f"expression pattern: {_ACTOR_ID_RE.pattern}")
    session_id = data.get("sessionId")
    if session_id is None:
        session_id = f"session-{_rand_suffix()}"
    if (not isinstance(session_id, str)
            or not _SESSION_ID_RE.fullmatch(session_id)):
        return _validation(
            f"1 validation error detected: Value '{session_id}' at "
            f"'sessionId' failed to satisfy constraint: Member must satisfy "
            f"regular expression pattern: {_SESSION_ID_RE.pattern}")
    if "eventTimestamp" not in data:
        return _validation("eventTimestamp is required")
    payload = data.get("payload")
    if not isinstance(payload, list) or not payload:
        return _validation("payload must be a non-empty list")
    for item in payload:
        if (not isinstance(item, dict) or len(item) != 1
                or next(iter(item)) not in _PAYLOAD_UNION_KEYS):
            return _validation(
                "payload entries must set exactly one of conversational, "
                "blob, or json")

    bucket = _events_bucket(memory_id, scope)
    token = data.get("clientToken")
    if isinstance(token, str) and token:
        for sessions in bucket.values():
            for session in sessions.values():
                for existing in session["events"]:
                    if existing.get("_clientToken") == token:
                        return json_response({"event": _public_event(existing)}, 201)

    session = bucket.setdefault(actor_id, {}).get(session_id)
    if session is None:
        session = {"createdAt": int(time.time()), "nextSeq": 0, "events": []}
        bucket[actor_id][session_id] = session
    session["nextSeq"] += 1
    event = {
        "memoryId": memory_id,
        "actorId": actor_id,
        "sessionId": session_id,
        "eventId": f"{session['nextSeq']}#{secrets.token_hex(8)}",
        "eventTimestamp": data["eventTimestamp"],
        "payload": copy.deepcopy(payload),
        "_createdAt": time.time(),
        "_seq": session["nextSeq"],
    }
    for field in ("branch", "metadata"):
        if field in data:
            event[field] = copy.deepcopy(data[field])
    if isinstance(token, str) and token:
        event["_clientToken"] = token
    session["events"].append(event)
    _mem_set(_memory_events, memory_id, scope, bucket)
    return json_response({"event": _public_event(event)}, 201)


def _find_event(memory_id, scope, actor_id, session_id, event_id):
    bucket = _events_bucket(memory_id, scope)
    session = bucket.get(actor_id, {}).get(session_id)
    if session is None:
        return None
    for event in session["events"]:
        if event["eventId"] == event_id:
            return event
    return None


def _get_event(raw_memory_id, actor_id, session_id, event_id):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    event = _find_event(memory_id, scope, unquote(actor_id),
                        unquote(session_id), unquote(event_id))
    if event is None:
        return _not_found(f"Event '{unquote(event_id)}' not found")
    return json_response({"event": _public_event(event)})


def _delete_event(raw_memory_id, actor_id, session_id, event_id):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    actor_id, session_id, event_id = (
        unquote(actor_id), unquote(session_id), unquote(event_id))
    bucket = _events_bucket(memory_id, scope)
    session = bucket.get(actor_id, {}).get(session_id)
    events = [] if session is None else session["events"]
    remaining = [event for event in events if event["eventId"] != event_id]
    if len(remaining) == len(events):
        return _not_found(f"Event '{event_id}' not found")
    session["events"] = remaining
    _mem_set(_memory_events, memory_id, scope, bucket)
    return json_response({"eventId": event_id})


def _event_metadata_matches(metadata, expressions):
    for expression in expressions:
        key = (expression.get("left") or {}).get("metadataKey")
        operator = expression.get("operator")
        present = key in metadata
        if operator == "EXISTS":
            if not present:
                return False
        elif operator == "NOT_EXISTS":
            if present:
                return False
        elif operator == "EQUALS_TO":
            right = ((expression.get("right") or {}).get("metadataValue")
                     or {}).get("stringValue")
            if not present or (metadata[key] or {}).get("stringValue") != right:
                return False
        else:
            return False
    return True


def _list_events(raw_memory_id, actor_id, session_id, body):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    data = _parse_body(body)
    bucket = _events_bucket(memory_id, scope)
    session = bucket.get(unquote(actor_id), {}).get(unquote(session_id))
    events = list(session["events"]) if session else []

    branch = (data.get("filter") or {}).get("branch")
    if branch and branch.get("name"):
        name = branch["name"]
        if branch.get("includeParentBranches"):
            by_id = {event["eventId"]: event for event in events}
            keep = set()
            for event in events:
                if (event.get("branch") or {}).get("name") != name:
                    continue
                keep.add(event["eventId"])
                root = (event.get("branch") or {}).get("rootEventId")
                while root in by_id and root not in keep:
                    keep.add(root)
                    root = (by_id[root].get("branch") or {}).get("rootEventId")
            events = [event for event in events if event["eventId"] in keep]
        else:
            events = [event for event in events
                      if (event.get("branch") or {}).get("name") == name]
    expressions = (data.get("filter") or {}).get("eventMetadata") or []
    if expressions:
        events = [event for event in events
                  if _event_metadata_matches(event.get("metadata") or {},
                                             expressions)]

    include_payloads = data.get("includePayloads") is not False
    items = []
    for event in events:
        public = _public_event(event)
        if not include_payloads:
            public.pop("payload", None)
        items.append(public)
    page, error = _memory_page(items, data)
    if error:
        return error
    return json_response({
        "events": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


def _list_actors(raw_memory_id, body):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    data = _parse_body(body)
    items = [{"actorId": actor_id}
             for actor_id in _events_bucket(memory_id, scope)]
    page, error = _memory_page(items, data)
    if error:
        return error
    return json_response({
        "actorSummaries": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


def _list_sessions(raw_memory_id, actor_id, body):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    data = _parse_body(body)
    actor_id = unquote(actor_id)
    sessions = _events_bucket(memory_id, scope).get(actor_id, {})
    only_with_events = (
        (data.get("filter") or {}).get("eventFilter") == "HAS_EVENTS")
    items = [
        {"sessionId": session_id, "actorId": actor_id,
         "createdAt": session["createdAt"]}
        for session_id, session in sessions.items()
        if session["events"] or not only_with_events
    ]
    page, error = _memory_page(items, data)
    if error:
        return error
    return json_response({
        "sessionSummaries": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


# --- long-term memory records ----------------------------------------------

def _record_id():
    return "mem-" + "".join(
        secrets.choice(string.ascii_letters + string.digits + "-_")
        for _ in range(40))


def _records_bucket(memory_id, scope):
    return _mem_get(_memory_records, memory_id, scope, {})


def _record_summary(record, score=None):
    summary = {key: copy.deepcopy(value) for key, value in record.items()
               if not key.startswith("_")}
    if score is not None:
        summary["score"] = score
    return summary


def _namespace_matches(pattern, namespaces):
    if not pattern:
        return True
    regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
    return any(re.match(regex, namespace or "")
               for namespace in namespaces)


def _ts_value(value):
    """Comparable epoch float for a metadata timestamp, or None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return datetime.datetime.fromisoformat(
                value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _meta_scalar(value):
    """A MemoryRecordMetadataValue union member reduced to a python value."""
    if not isinstance(value, dict):
        return None
    if "stringValue" in value:
        return value["stringValue"]
    if "stringListValue" in value:
        return value["stringListValue"]
    if "numberValue" in value:
        return value["numberValue"]
    if "dateTimeValue" in value:
        return _ts_value(value["dateTimeValue"])
    return None


def _compare_meta(left, right, operator):
    if left is None or right is None:
        return False
    if operator == "EQUALS_TO":
        if isinstance(left, list):
            return right in left or left == right
        return left == right
    if operator == "CONTAINS":
        if isinstance(left, str) and isinstance(right, str):
            return right in left
        if isinstance(left, list):
            return right in left
        return False
    left_ts, right_ts = _ts_value(left), _ts_value(right)
    if isinstance(left, (int, float)) and not isinstance(left, bool) \
            and isinstance(right, (int, float)) and not isinstance(right, bool):
        left_ts, right_ts = float(left), float(right)
    if left_ts is None or right_ts is None:
        return False
    if operator == "BEFORE":
        return left_ts < right_ts
    if operator == "AFTER":
        return left_ts > right_ts
    if operator == "GREATER_THAN":
        return left_ts > right_ts
    if operator == "GREATER_THAN_OR_EQUALS":
        return left_ts >= right_ts
    if operator == "LESS_THAN":
        return left_ts < right_ts
    if operator == "LESS_THAN_OR_EQUALS":
        return left_ts <= right_ts
    return False


def _metadata_filters_match(metadata, expressions):
    for expression in expressions:
        if not isinstance(expression, dict):
            return False
        key = (expression.get("left") or {}).get("metadataKey")
        operator = expression.get("operator")
        present = key in metadata
        if operator == "EXISTS":
            if not present:
                return False
            continue
        if operator == "NOT_EXISTS":
            if present:
                return False
            continue
        right = _meta_scalar(
            (expression.get("right") or {}).get("metadataValue"))
        if not present or not _compare_meta(
                _meta_scalar(metadata.get(key)), right, operator):
            return False
    return True


def _valid_namespaces(namespaces):
    return (isinstance(namespaces, list) and len(namespaces) <= 1
            and all(isinstance(ns, str) and _NAMESPACE_RE.fullmatch(ns)
                    for ns in namespaces))


def _batch_result(record_id, status, request_id=None, error=None):
    result = {"memoryRecordId": record_id, "status": status}
    if request_id is not None:
        result["requestIdentifier"] = request_id
    if error:
        result["errorCode"] = 400
        result["errorMessage"] = error
    return result


def _batch_create_memory_records(raw_memory_id, body):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    data = _parse_body(body)
    entries = data.get("records")
    if not isinstance(entries, list) or not entries:
        return _validation("records must be a non-empty list")
    bucket = dict(_records_bucket(memory_id, scope))
    succeeded, failed = [], []
    for entry in entries:
        request_id = entry.get("requestIdentifier") if isinstance(entry, dict) else None
        record_id = _record_id()
        problem = None
        if not isinstance(entry, dict):
            problem = "record must be an object"
        elif not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
            problem = "requestIdentifier must match pattern [a-zA-Z0-9_-]+"
        elif not _valid_namespaces(entry.get("namespaces")):
            problem = "namespaces must be a list of at most one valid namespace"
        elif not isinstance(entry.get("content"), dict) \
                or not isinstance(entry["content"].get("text"), str) \
                or not 1 <= len(entry["content"]["text"]) <= 16000:
            problem = "content must be an object with a 'text' string of 1 to 16000 characters"
        elif "timestamp" not in entry:
            problem = "timestamp is required"
        elif "memoryStrategyId" in entry and (
                not isinstance(entry["memoryStrategyId"], str)
                or not 1 <= len(entry["memoryStrategyId"]) <= 100):
            problem = "memoryStrategyId must be a string of 1 to 100 characters"
        if problem:
            failed.append(_batch_result(
                record_id, "FAILED", request_id, problem))
            continue
        record = {
            "memoryRecordId": record_id,
            "content": copy.deepcopy(entry["content"]),
            "memoryStrategyId": entry.get("memoryStrategyId", ""),
            "namespaces": copy.deepcopy(entry["namespaces"]),
            "createdAt": entry["timestamp"],
        }
        if "metadata" in entry:
            record["metadata"] = copy.deepcopy(entry["metadata"])
        bucket[record_id] = record
        succeeded.append(_batch_result(record_id, "SUCCEEDED", request_id))
    _mem_set(_memory_records, memory_id, scope, bucket)
    return json_response(
        {"successfulRecords": succeeded, "failedRecords": failed}, 201)


def _batch_update_memory_records(raw_memory_id, body):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    data = _parse_body(body)
    entries = data.get("records")
    if not isinstance(entries, list) or not entries:
        return _validation("records must be a non-empty list")
    bucket = dict(_records_bucket(memory_id, scope))
    succeeded, failed = [], []
    for entry in entries:
        record_id = entry.get("memoryRecordId") if isinstance(entry, dict) else None
        problem = None
        if not isinstance(entry, dict):
            problem = "record must be an object"
        elif not isinstance(record_id, str) or not record_id:
            problem = "memoryRecordId is required"
        elif "timestamp" not in entry:
            problem = "timestamp is required"
        elif record_id not in bucket:
            problem = f"Memory record '{record_id}' not found"
        elif "namespaces" in entry and not _valid_namespaces(entry["namespaces"]):
            problem = "namespaces must be a list of at most one valid namespace"
        if problem:
            failed.append(_batch_result(
                record_id or "", "FAILED",
                entry.get("requestIdentifier") if isinstance(entry, dict) else None,
                problem))
            continue
        record = dict(bucket[record_id])
        for field in ("content", "namespaces", "memoryStrategyId", "metadata"):
            if field in entry:
                record[field] = copy.deepcopy(entry[field])
        record["_updatedAt"] = entry["timestamp"]
        bucket[record_id] = record
        succeeded.append(_batch_result(
            record_id, "SUCCEEDED", entry.get("requestIdentifier")))
    _mem_set(_memory_records, memory_id, scope, bucket)
    return json_response(
        {"successfulRecords": succeeded, "failedRecords": failed})


def _batch_delete_memory_records(raw_memory_id, body):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    data = _parse_body(body)
    entries = data.get("records")
    if not isinstance(entries, list) or not entries:
        return _validation("records must be a non-empty list")
    bucket = dict(_records_bucket(memory_id, scope))
    succeeded, failed = [], []
    for entry in entries:
        record_id = entry.get("memoryRecordId") if isinstance(entry, dict) else None
        if not isinstance(record_id, str) or not record_id:
            failed.append(_batch_result("", "FAILED", None,
                                        "memoryRecordId is required"))
        elif record_id not in bucket:
            failed.append(_batch_result(
                record_id, "FAILED", entry.get("requestIdentifier"),
                f"Memory record '{record_id}' not found"))
        else:
            del bucket[record_id]
            succeeded.append(_batch_result(
                record_id, "SUCCEEDED", entry.get("requestIdentifier")))
    _mem_set(_memory_records, memory_id, scope, bucket)
    return json_response(
        {"successfulRecords": succeeded, "failedRecords": failed})


def _get_memory_record(raw_memory_id, record_id):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    record_id = unquote(record_id)
    record = _records_bucket(memory_id, scope).get(record_id)
    if record is None:
        return _not_found(f"Memory record '{record_id}' not found")
    return json_response({"memoryRecord": _record_summary(record)})


def _delete_memory_record(raw_memory_id, record_id):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    record_id = unquote(record_id)
    record = _records_bucket(memory_id, scope).get(record_id)
    if record is None:
        return _not_found(f"Memory record '{record_id}' not found")
    bucket = dict(_records_bucket(memory_id, scope))
    del bucket[record_id]
    _mem_set(_memory_records, memory_id, scope, bucket)
    return json_response({"memoryRecordId": record_id})


def _list_memory_records(raw_memory_id, body):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    data = _parse_body(body)
    namespace = data.get("namespace") or data.get("namespacePath")
    items = []
    for record in _records_bucket(memory_id, scope).values():
        if data.get("memoryStrategyId") and \
                record.get("memoryStrategyId") != data["memoryStrategyId"]:
            continue
        if not _namespace_matches(namespace, record.get("namespaces") or []):
            continue
        if data.get("metadataFilters") and not _metadata_filters_match(
                record.get("metadata") or {}, data["metadataFilters"]):
            continue
        items.append(_record_summary(record))
    page, error = _memory_page(items, data)
    if error:
        return error
    return json_response({
        "memoryRecordSummaries": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


def _retrieve_memory_records(raw_memory_id, body):
    memory_id, scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    data = _parse_body(body)
    criteria = data.get("searchCriteria")
    if not isinstance(criteria, dict) \
            or not isinstance(criteria.get("searchQuery"), str) \
            or not criteria["searchQuery"]:
        return _validation("searchCriteria.searchQuery is required")
    namespace = data.get("namespace") or data.get("namespacePath")
    terms = set(re.findall(r"[a-z0-9]+", criteria["searchQuery"].lower()))
    scored = []
    for record in _records_bucket(memory_id, scope).values():
        if criteria.get("memoryStrategyId") and \
                record.get("memoryStrategyId") != criteria["memoryStrategyId"]:
            continue
        if not _namespace_matches(namespace, record.get("namespaces") or []):
            continue
        if criteria.get("metadataFilters") and not _metadata_filters_match(
                record.get("metadata") or {}, criteria["metadataFilters"]):
            continue
        text = (record.get("content") or {}).get("text") or ""
        if not isinstance(text, str):
            text = str(text)
        hits = terms & set(re.findall(r"[a-z0-9]+", text.lower()))
        score = len(hits) / len(terms) if terms else 0.0
        if score <= 0:
            continue
        scored.append(_record_summary(record, score))
    scored.sort(key=lambda item: -item["score"])
    top_k = criteria.get("topK")
    if isinstance(top_k, int) and not isinstance(top_k, bool) and top_k >= 1:
        scored = scored[:top_k]
    page, error = _memory_page(scored, data)
    if error:
        return error
    return json_response({
        "memoryRecordSummaries": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


# --- extraction jobs: extraction never runs, so no job is ever eligible ------

def _start_extraction_job(raw_memory_id, body):
    _memory_id, _scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    job = _parse_body(body).get("extractionJob")
    job_id = job.get("jobId") if isinstance(job, dict) else None
    if not isinstance(job_id, str) or not job_id:
        return _validation("extractionJob.jobId is required")
    return _not_found(f"Extraction job '{job_id}' not found")


def _list_extraction_jobs(raw_memory_id, body):
    _memory_id, _scope, error = _resolve_memory(raw_memory_id)
    if error:
        return error
    page, error = _memory_page([], _parse_body(body))
    if error:
        return error
    return json_response({"jobs": page["items"]})


def _memory_data_plane(method, rest, body):
    """Dispatch ``/memories/...`` data-plane paths; None when not a match.

    ``memoryId`` and ``actorId`` may carry literal ``/`` (an ARN and the
    ActorId pattern allow it), so every split anchors on a fixed suffix."""
    if "/actor/" in rest:
        memory_id, _, actor_rest = rest.partition("/actor/")
        if actor_rest.endswith("/sessions"):
            if method == "POST":
                return _list_sessions(
                    memory_id, actor_rest[:-len("/sessions")], body)
            return None
        actor_id, sep, tail = actor_rest.rpartition("/sessions/")
        if sep:
            if "/events/" in tail:
                session_id, _, event_id = tail.partition("/events/")
                if "/" in event_id:
                    return None
                if method == "GET":
                    return _get_event(memory_id, actor_id, session_id, event_id)
                if method == "DELETE":
                    return _delete_event(
                        memory_id, actor_id, session_id, event_id)
                return None
            if "/" not in tail and method == "POST":
                return _list_events(memory_id, actor_id, tail, body)
        return None
    if rest.endswith("/extractionJobs/start"):
        if method == "POST":
            return _start_extraction_job(
                rest[:-len("/extractionJobs/start")], body)
        return None
    if rest.endswith("/extractionJobs"):
        if method == "POST":
            return _list_extraction_jobs(rest[:-len("/extractionJobs")], body)
        return None
    if rest.endswith("/events"):
        if method == "POST":
            return _create_event(rest[:-len("/events")], body)
        return None
    if rest.endswith("/actors"):
        if method == "POST":
            return _list_actors(rest[:-len("/actors")], body)
        return None
    if rest.endswith("/retrieve"):
        if method == "POST":
            return _retrieve_memory_records(rest[:-len("/retrieve")], body)
        return None
    for suffix, handler in (
            ("/memoryRecords/batchCreate", _batch_create_memory_records),
            ("/memoryRecords/batchUpdate", _batch_update_memory_records),
            ("/memoryRecords/batchDelete", _batch_delete_memory_records)):
        if rest.endswith(suffix):
            if method == "POST":
                return handler(rest[:-len(suffix)], body)
            return None
    if rest.endswith("/memoryRecords"):
        if method == "POST":
            return _list_memory_records(rest[:-len("/memoryRecords")], body)
        return None
    if "/memoryRecord/" in rest:
        memory_id, _, record_id = rest.partition("/memoryRecord/")
        if "/" not in record_id and method == "GET":
            return _get_memory_record(memory_id, record_id)
        return None
    if "/memoryRecords/" in rest:
        memory_id, _, record_id = rest.partition("/memoryRecords/")
        if "/" not in record_id and method == "DELETE":
            return _delete_memory_record(memory_id, record_id)
        return None
    return None


def _version_snapshot(runtime):
    return {key: copy.deepcopy(value) for key, value in runtime.items()
            if not key.startswith("_")}


def _runtime_versions(runtime):
    versions = runtime.get("_versions")
    if versions:
        return versions
    current = runtime.get("agentRuntimeVersion", "1")
    return {current: _version_snapshot(runtime)}


def _version_summary(runtime, version):
    snapshot = _runtime_versions(runtime)[version]
    return {
        "agentRuntimeArn": runtime["agentRuntimeArn"],
        "agentRuntimeId": runtime["agentRuntimeId"],
        "agentRuntimeVersion": version,
        "agentRuntimeName": snapshot["agentRuntimeName"],
        **({"description": snapshot["description"]} if snapshot.get("description") else {}),
        "lastUpdatedAt": _iso(snapshot["lastUpdatedAt"]),
        "status": snapshot["status"],
    }


# ---------------------------------------------------------------------------
# Control plane — AgentRuntime
# ---------------------------------------------------------------------------

_LIFECYCLE_MIN_SECONDS = 60
_LIFECYCLE_MAX_SECONDS = 28800                   # runtimes on microVMs
_LIFECYCLE_MAX_SECONDS_INSTANCES = 1209600       # runtimes on a capacity provider (14 days)


def _lifecycle_error(data):
    """Validate lifecycleConfiguration as the model and the lifecycle-settings guide define it."""
    lifecycle = data.get("lifecycleConfiguration")
    if lifecycle is None:
        return None
    if not isinstance(lifecycle, dict):
        return "lifecycleConfiguration must be an object"
    maximum = (_LIFECYCLE_MAX_SECONDS_INSTANCES if data.get("capacityProviderConfiguration")
               else _LIFECYCLE_MAX_SECONDS)
    for field in ("idleRuntimeSessionTimeout", "maxLifetime"):
        value = lifecycle.get(field)
        if value is None:
            continue
        if (isinstance(value, bool) or not isinstance(value, int)
                or not _LIFECYCLE_MIN_SECONDS <= value <= maximum):
            return (f"lifecycleConfiguration.{field} must be an integer between "
                    f"{_LIFECYCLE_MIN_SECONDS} and {maximum}")
    idle, lifetime = lifecycle.get("idleRuntimeSessionTimeout"), lifecycle.get("maxLifetime")
    if idle is not None and lifetime is not None and idle > lifetime:
        return "lifecycleConfiguration.idleRuntimeSessionTimeout must be less than or equal to maxLifetime"
    return None


def _create_agent_runtime(body):
    data = _parse_body(body)
    name = data.get("agentRuntimeName")
    if not name or not _NAME_RE.match(name):
        return _validation("agentRuntimeName must match ^[a-zA-Z][a-zA-Z0-9_]{0,47}$")
    for field in ("agentRuntimeArtifact", "roleArn"):
        if not data.get(field):
            return _validation(f"{field} is required")
    # Measured on AWS: required although the resource reference lists it as optional and the model omits it.
    if not data.get("networkConfiguration"):
        return _validation("NetworkConfiguration is required")
    error = _lifecycle_error(data)
    if error:
        return _validation(error)
    if any(r.get("agentRuntimeName") == name for r in _runtimes.values()):
        return _conflict(f"Agent runtime with name {name} already exists")

    runtime_id = _resource_id(name)
    version = "1"
    now = now_iso()
    arn = _runtime_arn(runtime_id)
    workload = {"workloadIdentityArn": _workload_identity_arn(name)}
    record = {
        "agentRuntimeArn": arn,
        "agentRuntimeName": name,
        "agentRuntimeId": runtime_id,
        "agentRuntimeVersion": version,
        "createdAt": now,
        "lastUpdatedAt": now,
        "roleArn": data["roleArn"],
        "networkConfiguration": data["networkConfiguration"],
        "status": "READY",
        "agentRuntimeArtifact": data["agentRuntimeArtifact"],
        "workloadIdentityDetails": workload,
    }
    for opt in ("description", "protocolConfiguration", "environmentVariables",
                "authorizerConfiguration", "requestHeaderConfiguration",
                "lifecycleConfiguration", "metadataConfiguration",
                "filesystemConfigurations", "capacityProviderConfiguration",
                "platformVersion", "hooksConfiguration", "cpuConfigurations",
                "resourceConfigurations", "workloadIdentityTemplateArn"):
        if opt in data:
            record[opt] = data[opt]
    tags = data.get("tags") or {}
    if not isinstance(tags, dict) or len(tags) > 50:
        return _validation("tags must be a map of at most 50 entries")
    record["_tags"] = copy.deepcopy(tags)
    record["_versions"] = {version: _version_snapshot(record)}
    _runtimes[runtime_id] = record
    # AWS creates the DEFAULT endpoint with the runtime, pointing at the latest version.
    _endpoints[runtime_id] = {"DEFAULT": _endpoint_record(record, "DEFAULT", version)}

    # AWS returns CREATING at create time; the runtime settles to READY.
    return json_response({
        "agentRuntimeArn": arn,
        "workloadIdentityDetails": workload,
        "agentRuntimeId": runtime_id,
        "agentRuntimeVersion": version,
        "createdAt": now,
        "status": "CREATING",
    })


def _get_agent_runtime(runtime_id, query_params=None):
    record = _runtimes.get(runtime_id)
    if record is None:
        return _runtime_not_found(runtime_id)
    version = _agentcore_query_value(query_params, "version")
    if version is None:
        selected = record
    else:
        selected = _runtime_versions(record).get(str(version))
        if selected is None:
            return _not_found(
                f"Agent runtime version {version} for runtime {runtime_id} not found"
            )
    out = {key: value for key, value in selected.items()
           if not key.startswith("_")}
    return json_response(out)


def _list_agent_runtimes(query_params):
    summaries = []
    for r in _runtimes.values():
        summaries.append({
            "agentRuntimeArn": r["agentRuntimeArn"],
            "agentRuntimeId": r["agentRuntimeId"],
            "agentRuntimeVersion": r["agentRuntimeVersion"],
            "agentRuntimeName": r["agentRuntimeName"],
            "description": r.get("description", ""),
            "lastUpdatedAt": _iso(r["lastUpdatedAt"]),
            "status": r["status"],
        })
    page, error = _paginate_agentcore_results(summaries, query_params)
    if error:
        return error
    return json_response({
        "agentRuntimes": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


def _list_agent_runtime_versions(runtime_id, query_params):
    record = _runtimes.get(runtime_id)
    if record is None:
        return _runtime_not_found(runtime_id)
    items = [
        _version_summary(record, version)
        for version in sorted(_runtime_versions(record), key=int, reverse=True)
    ]
    page, error = _paginate_agentcore_results(items, query_params)
    if error:
        return error
    return json_response({
        "agentRuntimes": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


def _update_agent_runtime(runtime_id, body):
    record = _runtimes.get(runtime_id)
    if record is None:
        return _runtime_not_found(runtime_id)
    data = _parse_body(body)
    for field in ("agentRuntimeArtifact", "roleArn"):
        if not data.get(field):
            return _validation(f"{field} is required")
    # Measured on AWS: required although the resource reference lists it as optional and the model omits it.
    if not data.get("networkConfiguration"):
        return _validation("NetworkConfiguration is required")
    error = _lifecycle_error(data)
    if error:
        return _validation(error)

    versions = record.get("_versions")
    if not versions:
        versions = {
            record.get("agentRuntimeVersion", "1"): _version_snapshot(record)
        }
        record["_versions"] = versions

    _stop_container(runtime_id)
    now = now_iso()
    new_version = str(int(record["agentRuntimeVersion"]) + 1)
    record["agentRuntimeVersion"] = new_version
    record["lastUpdatedAt"] = now
    record["status"] = "READY"
    for field in ("agentRuntimeArtifact", "roleArn", "networkConfiguration"):
        record[field] = data[field]
    for opt in ("description", "protocolConfiguration", "environmentVariables",
                "authorizerConfiguration", "requestHeaderConfiguration",
                "lifecycleConfiguration", "metadataConfiguration",
                "filesystemConfigurations", "capacityProviderConfiguration",
                "platformVersion", "hooksConfiguration", "cpuConfigurations",
                "resourceConfigurations", "workloadIdentityTemplateArn"):
        if opt in data:
            record[opt] = data[opt]

    versions[new_version] = _version_snapshot(record)
    default = (_endpoints.get(runtime_id) or {}).get("DEFAULT")
    if default:
        default.update(targetVersion=new_version, liveVersion=new_version, lastUpdatedAt=now)
    return json_response({
        "agentRuntimeArn": record["agentRuntimeArn"],
        "agentRuntimeId": runtime_id,
        "workloadIdentityDetails": record.get("workloadIdentityDetails"),
        "agentRuntimeVersion": new_version,
        "createdAt": _iso(record["createdAt"]),
        "lastUpdatedAt": now,
        "status": "UPDATING",
    })


def _delete_agent_runtime(runtime_id):
    record = _runtimes.get(runtime_id)
    if record is None:
        return _runtime_not_found(runtime_id)
    _stop_container(runtime_id)
    with _container_lock:
        prefix = _container_key(runtime_id, "")[:3]
        for key in [key for key in _session_storage if key[:3] == prefix]:
            _remove_session_storage(key)
    _resource_policies.pop(record["agentRuntimeArn"], None)
    for endpoint in (_endpoints.get(runtime_id) or {}).values():
        _resource_policies.pop(endpoint.get("agentRuntimeEndpointArn"), None)
    _runtimes.pop(runtime_id, None)
    _endpoints.pop(runtime_id, None)
    return json_response({"status": "DELETING", "agentRuntimeId": runtime_id})


# ---------------------------------------------------------------------------
# Control plane — Code Interpreter (custom). Its sessions are further down.
# ---------------------------------------------------------------------------

_CODE_INTERPRETER_NETWORK_MODES = ("PUBLIC", "SANDBOX", "VPC")
_CODE_INTERPRETER_ID_RE = re.compile(
    r"(aws\.codeinterpreter\.v1|[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10})")


def _code_interpreter_arn(code_interpreter_id):
    return (f"arn:aws:bedrock-agentcore:{get_region()}:{get_account_id()}:"
            f"code-interpreter-custom/{code_interpreter_id}")


def _code_interpreter_not_found(code_interpreter_id):
    return _not_found(f"Code interpreter '{code_interpreter_id}' not found")


def _check_code_interpreter_id(code_interpreter_id):
    if not _CODE_INTERPRETER_ID_RE.fullmatch(code_interpreter_id):
        return _validation(
            f"1 validation error detected: Value '{code_interpreter_id}' at "
            f"'codeInterpreterId' failed to satisfy constraint: Member must satisfy "
            f"regular expression pattern: {_CODE_INTERPRETER_ID_RE.pattern}")
    return None


def _create_code_interpreter(body):
    data = _parse_body(body)
    name = data.get("name")
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        return _validation("name must match ^[a-zA-Z][a-zA-Z0-9_]{0,47}$")
    network = data.get("networkConfiguration")
    if not isinstance(network, dict) or network.get("networkMode") not in _CODE_INTERPRETER_NETWORK_MODES:
        return _validation("networkConfiguration.networkMode must be PUBLIC, SANDBOX or VPC")
    if network["networkMode"] == "VPC":
        vpc = network.get("vpcConfig")
        if not isinstance(vpc, dict) or not vpc.get("subnets") or not vpc.get("securityGroups"):
            return _validation("networkConfiguration.vpcConfig is required when networkMode is VPC")
    tags = data.get("tags") or {}
    if not isinstance(tags, dict) or len(tags) > 50:
        return _validation("tags must be a map of at most 50 entries")
    if any(r["name"] == name for r in _code_interpreters.values()):
        return _conflict(f"Code interpreter with name {name} already exists")

    code_interpreter_id = _resource_id(name)
    now = now_iso()
    record = {
        "codeInterpreterId": code_interpreter_id,
        "codeInterpreterArn": _code_interpreter_arn(code_interpreter_id),
        "name": name,
        "networkConfiguration": network,
        "status": "READY",
        "createdAt": now,
        "lastUpdatedAt": now,
        "_tags": copy.deepcopy(tags),
    }
    for field in ("description", "executionRoleArn", "certificates", "filesystemConfigurations"):
        if field in data:
            record[field] = copy.deepcopy(data[field])
    _code_interpreters[code_interpreter_id] = record
    # AWS answers CREATING; the code interpreter then settles to READY.
    return json_response({
        "codeInterpreterId": code_interpreter_id,
        "codeInterpreterArn": record["codeInterpreterArn"],
        "createdAt": now,
        "status": "CREATING",
    }, 202)


def _get_code_interpreter(code_interpreter_id):
    error = _check_code_interpreter_id(code_interpreter_id)
    if error:
        return error
    record = _code_interpreters.get(code_interpreter_id)
    if record is None:
        return _code_interpreter_not_found(code_interpreter_id)
    return json_response({key: value for key, value in record.items()
                          if not key.startswith("_")})


def _list_code_interpreters(query_params):
    interpreter_type = _agentcore_query_value(query_params, "type")
    if interpreter_type not in (None, "SYSTEM", "CUSTOM"):
        return _validation("type must be SYSTEM or CUSTOM")
    # Only custom code interpreters exist here; AWS's built-in aws.codeinterpreter.v1 (type SYSTEM) is not
    # modelled, as sessions on it are not emulated.
    records = [] if interpreter_type == "SYSTEM" else list(_code_interpreters.values())
    summaries = [{
        "codeInterpreterId": r["codeInterpreterId"],
        "codeInterpreterArn": r["codeInterpreterArn"],
        "name": r["name"],
        **({"description": r["description"]} if r.get("description") else {}),
        "status": r["status"],
        "createdAt": r["createdAt"],
        "lastUpdatedAt": r["lastUpdatedAt"],
    } for r in records]
    page, error = _paginate_agentcore_results(summaries, query_params)
    if error:
        return error
    return json_response({
        "codeInterpreterSummaries": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


def _delete_code_interpreter(code_interpreter_id):
    error = _check_code_interpreter_id(code_interpreter_id)
    if error:
        return error
    if _code_interpreters.get(code_interpreter_id) is None:
        return _code_interpreter_not_found(code_interpreter_id)
    _ci_forget_sessions(code_interpreter_id)
    _code_interpreters.pop(code_interpreter_id, None)
    return json_response({
        "codeInterpreterId": code_interpreter_id,
        "status": "DELETING",
        "lastUpdatedAt": now_iso(),
    }, 202)


# ---------------------------------------------------------------------------
# Control plane — AgentRuntimeEndpoint
# ---------------------------------------------------------------------------

def _create_agent_runtime_endpoint(runtime_id, body):
    runtime = _runtimes.get(runtime_id)
    if runtime is None:
        return _runtime_not_found(runtime_id)
    data = _parse_body(body)
    name = data.get("name")
    if not name or not _NAME_RE.match(name):
        return _validation("name must match ^[a-zA-Z][a-zA-Z0-9_]{0,47}$")
    endpoints = _endpoints.get(runtime_id) or {}
    if name in endpoints:
        return _conflict(f"Endpoint {name} already exists")
    target_version = str(data.get("agentRuntimeVersion") or runtime["agentRuntimeVersion"])
    if target_version not in _runtime_versions(runtime):
        return _validation(f"Agent runtime version {target_version} does not exist")
    endpoints = _endpoints.setdefault(runtime_id, {})
    record = _endpoint_record(runtime, name, target_version, data.get("description", ""))
    now = record["createdAt"]
    endpoints[name] = record
    return json_response({
        "targetVersion": target_version,
        "agentRuntimeEndpointArn": record["agentRuntimeEndpointArn"],
        "agentRuntimeArn": runtime["agentRuntimeArn"],
        "agentRuntimeId": runtime_id,
        "endpointName": name,
        "status": "CREATING",
        "createdAt": now,
    })


def _get_agent_runtime_endpoint(runtime_id, endpoint_name):
    record = (_endpoints.get(runtime_id) or {}).get(endpoint_name)
    if record is None:
        return _not_found(f"Endpoint {endpoint_name} not found")
    return json_response({
        "liveVersion": record.get("liveVersion"),
        "targetVersion": record.get("targetVersion"),
        "agentRuntimeEndpointArn": record["agentRuntimeEndpointArn"],
        "agentRuntimeArn": record["agentRuntimeArn"],
        "description": record.get("description", ""),
        "status": record["status"],
        "createdAt": _iso(record["createdAt"]),
        "lastUpdatedAt": _iso(record["lastUpdatedAt"]),
        "name": record["name"],
        "id": record["id"],
    })


def _list_agent_runtime_endpoints(runtime_id, query_params):
    if _runtimes.get(runtime_id) is None:
        return _runtime_not_found(runtime_id)
    endpoints = _endpoints.get(runtime_id) or {}
    items = []
    for record in endpoints.values():
        items.append({
            "name": record["name"],
            "liveVersion": record.get("liveVersion"),
            "targetVersion": record.get("targetVersion"),
            "agentRuntimeEndpointArn": record["agentRuntimeEndpointArn"],
            "agentRuntimeArn": record["agentRuntimeArn"],
            "status": record["status"],
            "id": record["id"],
            "description": record.get("description", ""),
            "createdAt": _iso(record["createdAt"]),
            "lastUpdatedAt": _iso(record["lastUpdatedAt"]),
        })
    page, error = _paginate_agentcore_results(items, query_params)
    if error:
        return error
    return json_response({
        "runtimeEndpoints": page["items"],
        **({"nextToken": page["nextToken"]} if "nextToken" in page else {}),
    })


def _update_agent_runtime_endpoint(runtime_id, endpoint_name, body):
    runtime = _runtimes.get(runtime_id)
    if runtime is None:
        return _runtime_not_found(runtime_id)
    record = (_endpoints.get(runtime_id) or {}).get(endpoint_name)
    if record is None:
        return _not_found(f"Endpoint {endpoint_name} not found")
    data = _parse_body(body)
    if data.get("agentRuntimeVersion") is not None:
        version = str(data["agentRuntimeVersion"])
        if version not in _runtime_versions(runtime):
            return _validation(f"Agent runtime version {version} does not exist")
        record["targetVersion"] = version
        record["liveVersion"] = version
    if "description" in data:
        record["description"] = data["description"]
    now = now_iso()
    record["lastUpdatedAt"] = now
    record["status"] = "READY"
    return json_response({
        "liveVersion": record.get("liveVersion"),
        "targetVersion": record.get("targetVersion"),
        "agentRuntimeEndpointArn": record["agentRuntimeEndpointArn"],
        "agentRuntimeArn": record["agentRuntimeArn"],
        "status": "UPDATING",
        "createdAt": _iso(record["createdAt"]),
        "lastUpdatedAt": now,
    })


def _delete_agent_runtime_endpoint(runtime_id, endpoint_name):
    endpoints = _endpoints.get(runtime_id) or {}
    if endpoint_name not in endpoints:
        return _not_found(f"Endpoint {endpoint_name} not found")
    endpoint = endpoints.pop(endpoint_name, None)
    if endpoint:
        _resource_policies.pop(endpoint.get("agentRuntimeEndpointArn"), None)
    return json_response({
        "status": "DELETING",
        "agentRuntimeId": runtime_id,
        "endpointName": endpoint_name,
    })


# ---------------------------------------------------------------------------
# Data plane — InvokeAgentRuntime
# ---------------------------------------------------------------------------

def _find_runtime(runtime_arn):
    """Resolve a runtime by the owner account encoded in its ARN."""
    owner = _arn_owner(runtime_arn)
    if owner is None:
        return None, None, None
    account_id, region = owner
    runtime = next(
        (
            record
            for record in _runtimes.values_scoped(account_id, region)
            if record["agentRuntimeArn"] == runtime_arn
        ),
        None,
    )
    return runtime, account_id, region


def _endpoint_for_qualifier(runtime, account_id, region, qualifier):
    if runtime is None:
        return None
    qualifier = qualifier or "DEFAULT"
    endpoints = _endpoints.get_scoped(account_id, region, runtime["agentRuntimeId"], {})
    return endpoints.get(qualifier)


def _principal_context(action, resource_arn, region):
    from ministack.core.iam_evaluator import caller_arn

    principal = caller_arn()
    parts = principal.split(":")
    account_id = parts[4] if len(parts) > 4 else get_account_id()
    if ":assumed-role/" in principal:
        principal_type = "AssumedRole"
    elif ":user/" in principal:
        principal_type = "User"
    else:
        principal_type = "Root"
    from ministack.core.iam_evaluator import EvalContext

    return EvalContext(
        principal_arn=principal,
        principal_type=principal_type,
        principal_account=account_id,
        action=action,
        resource_arn=resource_arn,
        region=region,
    )


def _resource_policy_decision(resource_arn, account_id, region, action):
    from ministack.core.iam_evaluator import evaluate_resource_policy

    policy = _resource_policies.get_scoped(account_id, region, resource_arn)
    if policy is None:
        return None
    return evaluate_resource_policy(
        policy, _principal_context(action, resource_arn, region)
    )


def _resource_policy_allows_invocation(
    runtime, account_id, region, qualifier, headers, query_params,
    action="bedrock-agentcore:InvokeAgentRuntime",
):
    from ministack.core.iam_evaluator import resource_policy_allows

    runtime_arn = runtime["agentRuntimeArn"]
    principal = _principal_context(action, runtime_arn, region)
    same_account = principal.principal_account == account_id
    runtime_policy = _resource_policies.get_scoped(account_id, region, runtime_arn)
    if not resource_policy_allows(runtime_policy, principal, same_account):
        return False

    # A named endpoint is an additional policy resource. AWS requires both the
    # runtime and endpoint policies for cross-account invocation.
    endpoint = _endpoint_for_qualifier(runtime, account_id, region, qualifier)
    if qualifier and endpoint is None:
        return False
    if not same_account and endpoint is None:
        return False
    if endpoint is not None:
        endpoint_arn = endpoint["agentRuntimeEndpointArn"]
        endpoint_policy = _resource_policies.get_scoped(
            account_id, region, endpoint_arn
        )
        endpoint_context = _principal_context(action, endpoint_arn, region)
        if not resource_policy_allows(
            endpoint_policy, endpoint_context, same_account
        ):
            return False
        if not same_account:
            from ministack.core.iam_evaluator import enforce
            from ministack.core.router import extract_access_key_id

            identity_result = enforce(
                extract_access_key_id(headers, query_params or {}),
                action,
                "bedrock-agentcore",
                region,
                resource_arn=endpoint_arn,
            )
            if identity_result is not None:
                return False
    return True


def resource_policy_allows_without_identity(path, query_params):
    """Return whether a same-account resource policy can replace an identity Allow."""
    from ministack.app import AUTH
    from ministack.core.iam_actions import agentcore_runtime_call
    if not AUTH:
        return False
    call = agentcore_runtime_call(path)
    if call is None:
        return False
    action, runtime_arn = call
    runtime, account_id, region = _find_runtime(runtime_arn)
    if runtime is None:
        return False
    principal = _principal_context(action, runtime_arn, region)
    if principal.principal_account != account_id:
        return False
    runtime_decision = _resource_policy_decision(runtime_arn, account_id, region, action)
    if runtime_decision is None or runtime_decision.decision != "Allow":
        return False
    qualifier = agentcore_qualifier(query_params)
    endpoint = _endpoint_for_qualifier(runtime, account_id, region, qualifier)
    if endpoint is None:
        return True
    endpoint_decision = _resource_policy_decision(
        endpoint["agentRuntimeEndpointArn"], account_id, region, action,
    )
    return endpoint_decision is not None and endpoint_decision.decision == "Allow"


def _invoke_agent_runtime(runtime_arn, headers, body, query_params=None):
    runtime, owner_account, owner_region = _find_runtime(runtime_arn)
    if runtime is None:
        return _not_found(f"Agent runtime {runtime_arn} not found")

    qualifier = agentcore_qualifier(query_params)
    endpoint = _endpoint_for_qualifier(runtime, owner_account, owner_region, qualifier)
    if qualifier and endpoint is None:
        return _not_found(f"Agent runtime endpoint {qualifier} not found")
    version = (endpoint or {}).get("liveVersion") or runtime["agentRuntimeVersion"]
    selected = _runtime_versions(runtime).get(str(version))
    if selected is None:
        return _not_found(f"Agent runtime version {version} for runtime {runtime['agentRuntimeId']} not found")

    from ministack.app import AUTH
    from ministack.core.iam_evaluator import caller_arn, pin_request_caller
    pin_request_caller(headers, query_params or {})
    if AUTH and not _resource_policy_allows_invocation(
        runtime, owner_account, owner_region, qualifier, headers, query_params
    ):
        return error_response_json(
            "AccessDeniedException",
            f"User: {caller_arn()} is not authorized to perform: "
            f"bedrock-agentcore:InvokeAgentRuntime on resource: {runtime_arn}",
            403,
        )

    with request_scope(owner_account, owner_region):
        return _invoke_agent_runtime_in_owner(selected, headers, body)


def _invoke_agent_runtime_in_owner(runtime, headers, body):

    requested_session = headers.get("x-amzn-bedrock-agentcore-runtime-session-id")
    session_id = requested_session or new_uuid()
    content_type = headers.get("content-type", "application/json")
    artifact = runtime.get("agentRuntimeArtifact", {}).get("containerConfiguration", {})
    if artifact.get("containerUri") and _docker_client() is not None:
        try:
            container = _runtime_container(runtime, requested_session)
            url = container._ministack_invocations_url
        except (RuntimeError, ValueError) as error:
            logger.warning("AgentCore runtime container failed: %s", error)
            return error_response_json("RuntimeClientError", str(error), 424)
        return _during_session(container, _invoke_container, url, body, headers, content_type, session_id)

    if _isolated(runtime):
        return error_response_json("RuntimeClientError", "VPC runtimes require a Docker container", 424)

    # Deterministic echo: return the request payload back under a stable shape
    # so contract tests can assert Invoke request/response handling without a
    # real model. No inference is performed.
    try:
        payload = json.loads(body) if body else {}
    except (ValueError, TypeError):
        payload = None
    response = {
        "agentRuntimeArn": runtime["agentRuntimeArn"],
        "input": payload,
    }
    out_body = json.dumps(response).encode("utf-8")
    out_headers = {
        "Content-Type": content_type,
        "x-amzn-bedrock-agentcore-runtime-session-id": session_id,
    }
    return 200, out_headers, out_body


_WORKER_REQUEST_HEADERS = (
    "accept", "x-amzn-trace-id", "traceparent", "tracestate", "baggage",
)
_WORKER_RESPONSE_HEADERS = (
    "x-amzn-trace-id", "traceparent", "tracestate", "baggage",
)

_invocation_socket = ContextVar("invocation_socket", default=None)


@contextmanager
def watch_invocation(receive):
    """Interrupt blocking reads even before the runtime sends headers."""
    disconnected = False
    current = None

    def disconnect():
        nonlocal disconnected
        disconnected = True
        if current is not None:
            try:
                current.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def register(sock):
        nonlocal current
        current = sock
        if disconnected:
            disconnect()

    async def watch():
        while (await receive())["type"] != "http.disconnect":
            pass
        disconnect()

    token = _invocation_socket.set(register)
    task = asyncio.create_task(watch())
    try:
        yield
    finally:
        task.cancel()
        disconnect()
        _invocation_socket.reset(token)


class _RuntimeConnection(http.client.HTTPConnection):
    def connect(self):
        timeout = self.timeout
        self.timeout = min(timeout, 30)
        super().connect()
        self.sock.settimeout(timeout)
        register = _invocation_socket.get()
        if register:
            register(self.sock)


class _RuntimeHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, request):
        if request.get_method() == "POST":
            return self.do_open(_RuntimeConnection, request)
        return super().http_open(request)


_LOCAL_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), _RuntimeHTTPHandler())


def _local_open(request, *, timeout):
    """Reach the local Docker endpoint without inheriting HTTP proxy settings."""
    return _LOCAL_HTTP.open(request, timeout=timeout)


_docker = None


def _docker_client():
    """A Docker client when the SDK is installed and the daemon answers, else None."""
    global _docker
    if _docker is None:
        try:
            import docker
            client = docker.from_env(timeout=60)
            client.ping()
            _docker = client
        except Exception:
            return None
    return _docker


def _container_key(runtime_id, version, session_id=""):
    return get_account_id(), get_region(), runtime_id, str(version), session_id or ""


# AWS defaults when a runtime sets no LifecycleConfiguration (botocore LifecycleConfiguration shape).
_DEFAULT_IDLE_SESSION_TIMEOUT = 900
_DEFAULT_MAX_SESSION_LIFETIME = 28800


def _session_clock():
    return time.monotonic()


def _session_seconds(value, default):
    """A lifecycle limit as seconds; anything that is not a positive integer falls back to the default."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else default


_expiry_thread = None


def _ensure_vpc_expiry():
    """Do not keep an idle ENI until the next service call. Caller holds _container_lock."""
    global _expiry_thread
    if _expiry_thread is not None:
        return

    def expire():
        global _expiry_thread
        while True:
            time.sleep(1)
            with _container_lock:
                if not any(getattr(c, "_vpc_workload", None)
                           for pool in (_containers, _ci_containers) for c in pool.values()):
                    _expiry_thread = None
                    return
                _reap_expired_sessions(isolated_only=True)
                _ci_expire(isolated_only=True)

    _expiry_thread = threading.Thread(target=expire, daemon=True, name="agentcore-vpc-expiry")
    _expiry_thread.start()


def _reap_expired_sessions(*, isolated_only=False):
    """End sessions idle past idleRuntimeSessionTimeout or older than maxLifetime. Runs on each AgentCore call."""
    now = _session_clock()
    for key, container in list(_containers.items()):
        if (isolated_only or not key[4]) and not getattr(container, "_vpc_workload", None):
            continue
        try:
            idle = now - container._ministack_last_used > container._ministack_idle_timeout
            active = getattr(container, "_vpc_active", 0) or not getattr(container, "_ready", True)
            expired = (idle and not active) or now - container._ministack_started > container._ministack_max_lifetime
        except Exception:
            logger.exception("Could not evaluate AgentCore session lifetime")
            continue
        if expired:
            _remove_container(_containers.pop(key))
    for key, (_, last_used) in list(_session_storage.items()):
        if key not in _containers and now - last_used > _SESSION_STORAGE_RETENTION:
            _remove_session_storage(key)


# AWS resets a session's storage after 14 days without a call.
_SESSION_STORAGE_RETENTION = 14 * 86400


def _session_storage_path(runtime):
    """Where filesystemConfigurations mounts session storage, or None."""
    for item in runtime.get("filesystemConfigurations") or []:
        path = ((item or {}).get("sessionStorage") or {}).get("mountPath")
        if path:
            return path.rstrip("/")
    return None


def _session_storage_mount(client, key, path, labels):
    """The session's storage, kept in a volume that outlives its containers. Caller holds _container_lock."""
    import docker

    if key not in _session_storage:
        _session_storage[key] = [client.volumes.create(labels=labels), _session_clock()]
    # no_copy: the directory starts empty on AWS, whatever the image has there.
    return docker.types.Mount(path, _session_storage[key][0].name, type="volume", no_copy=True)


def _open_session_storage(container, path):
    """Let any image user write to the mount: AWS stores permissions on it but does not enforce them."""
    with io.BytesIO() as buf:
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo(path.lstrip("/"))
            info.type, info.mode = tarfile.DIRTYPE, 0o777
            tar.addfile(info)
        container.put_archive("/", buf.getvalue())


def _remove_session_storage(key):
    volume, _ = _session_storage.pop(key)
    try:
        volume.remove()
    except Exception:
        logger.exception("Could not remove AgentCore session storage")


def _remove_container(container):
    try:
        container.remove(force=True, v=True)
    except Exception:
        logger.exception("Could not remove AgentCore runtime container")
    finally:
        workload = getattr(container, "_vpc_workload", None)
        if workload:
            workload.close()


def _remove_orphan_containers(client, labels):
    """Recover a container created just before a Docker API timeout."""
    try:
        matches = client.containers.list(
            all=True,
            filters={"label": [f"{name}={value}" for name, value in labels.items()]},
        )
        for match in matches:
            _remove_container(match)
    except Exception:
        logger.exception("Could not inspect orphaned AgentCore runtime containers")


def _stop_container(runtime_id):
    with _container_lock:
        prefix = _container_key(runtime_id, "")[:3]
        for key in [key for key in _containers if key[:3] == prefix]:
            _remove_container(_containers.pop(key))


# A DNS name (not an address) that MINISTACK_HOST may give.
_ADVERTISED_NAME_RE = re.compile(r"(?=.*[a-z])[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")


def _isolated(resource):
    return vpc_network.enabled() and resource["networkConfiguration"]["networkMode"] == "VPC"


def _attach_session(client, resource, kwargs, *, interpreter=False):
    from ministack.core.vpc_gateway import MMDS

    network = resource["networkConfiguration"]["vpcConfig" if interpreter else "networkModeConfig"]
    role = resource.get("executionRoleArn" if interpreter else "roleArn")
    # requireMMDSV2 is a runtime setting. A Code Interpreter session always needs the token, and its
    # metadata names the role execution_role whatever its IAM name.
    required = interpreter or (resource.get("metadataConfiguration") or {}).get("requireMMDSV2", False)
    owner = resource["codeInterpreterId" if interpreter else "agentRuntimeId"]
    workload = vpc_network.Workload(
        client, network["subnets"], network["securityGroups"], f"Amazon Bedrock AgentCore {owner}",
        "agentic_ai", kwargs["labels"], MMDS(role, required, "execution_role" if interpreter else None) if role else None)
    workload.configure(kwargs)
    return workload


def _runtime_network(client, run_kwargs, account):
    environment = run_kwargs["environment"]
    network = None
    address = None
    try:
        self_container = client.containers.get(os.environ.get("HOSTNAME", ""))
        self_container.reload()
        networks = self_container.attrs["NetworkSettings"]["Networks"]
        # DOCKER_NETWORK names MiniStack's own network, as for Lambda containers; else its first one.
        network = os.environ.get("DOCKER_NETWORK") or next(iter(networks), None)
        address = (networks.get(network) or {}).get("IPAddress") if network else None
    except Exception:
        pass  # MiniStack is running directly on the host.
    if network:
        run_kwargs["network"] = network
    else:
        run_kwargs["ports"] = {"8080/tcp": ("127.0.0.1", None)}
    # Reach MiniStack as a Lambda or ECS container does: AWS_ENDPOINT_URL for the SDKs, and the
    # AWS names of the APIs and Function URLs it emulates resolving to it rather than to AWS.
    from ministack.core import tls

    port = os.environ.get("GATEWAY_PORT") or os.environ.get("EDGE_PORT") or "4566"
    scheme = "https" if tls.use_ssl_enabled() else "http"
    # On MiniStack's network, by the DNS name it advertises (MINISTACK_HOST) when it has one, so a URL
    # the runtime builds from its endpoint works in any container that resolves that name.
    advertised = os.environ.get("MINISTACK_HOST", "").strip().lower().rsplit(":", 1)[0]
    if not (address and _ADVERTISED_NAME_RE.fullmatch(advertised) and advertised != "localhost"):
        advertised = None
    environment["AWS_ENDPOINT_URL"] = f"{scheme}://{advertised or address or 'host.docker.internal'}:{port}"
    hosts_address = address or emulated_hosts.HOST_GATEWAY
    hosts_mapped = emulated_hosts.add_to(run_kwargs, hosts_address, account)
    if advertised:
        run_kwargs.setdefault("extra_hosts", {})[advertised] = address
    return network, hosts_address, hosts_mapped


def _container_invocations_url(runtime, session_id=None):
    return _runtime_container(runtime, session_id)._ministack_invocations_url


_STARTUP_TIMEOUT = 120


class _StartupTimeout(RuntimeError):
    pass


def _wait_for_runtime(container, isolated):
    deadline = container._ready_deadline
    while container.status not in ("exited", "dead"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            if isolated:
                ping = vpc_service.Response(container._vpc_workload.holder, "/ping", None, {}, 1, 65536)
                ping.close()
                status = ping.status
            else:
                url = container._ministack_invocations_url.removesuffix("/invocations")
                with _local_open(url + "/ping", timeout=min(1, remaining)) as ping:
                    status = ping.status
            if 200 <= status < 300 and time.monotonic() < deadline:
                return
        except (OSError, EOFError, ValueError, http.client.HTTPException):
            pass
        container.reload()
        if container.status not in ("exited", "dead"):
            time.sleep(max(0, min(0.1, deadline - time.monotonic())))
    else:
        raise RuntimeError("Container did not become ready on port 8080")
    raise _StartupTimeout("Runtime initialization time exceeded. Please make sure that initialization completes in 120s.")


def _runtime_container(runtime, session_id=None):
    container = _start_runtime_container(runtime, session_id)
    # Callers sharing a start must see the same result, even after removal.
    with container._ready_lock:
        if container._ready_error:
            raise RuntimeError(container._ready_error)
        if container._ready:
            return container
        isolated = _isolated(runtime)
        try:
            _wait_for_runtime(container, isolated)
        except Exception as exc:
            if isinstance(exc, _StartupTimeout):
                message = str(exc)
            elif isolated:
                message = "VPC runtime failed its health check"
            else:
                image = runtime["agentRuntimeArtifact"]["containerConfiguration"]["containerUri"]
                message = f"Could not start runtime image {image}: {exc}"
            container._ready_error = message
            key = _container_key(runtime["agentRuntimeId"], runtime["agentRuntimeVersion"], session_id)
            with _container_lock:
                if _containers.get(key) is container:
                    _remove_container(_containers.pop(key))
            raise RuntimeError(message) from exc
        container._ministack_last_used = _session_clock()
        container._ready = True
        return container


def _start_runtime_container(runtime, session_id=None):
    """Start the declared image once per runtime version and session, then use its port 8080.

    Each runtimeSessionId gets its own container, as AWS gives each session its own microVM; calls
    without a session id share one container per version.
    """
    artifact = runtime.get("agentRuntimeArtifact", {}).get("containerConfiguration", {})
    image = artifact.get("containerUri")
    if not isinstance(image, str) or not image:
        raise ValueError("Agent runtime has no containerConfiguration.containerUri")
    key = _container_key(runtime["agentRuntimeId"], runtime["agentRuntimeVersion"], session_id)
    with _container_lock:
        _reap_expired_sessions()
        container = _containers.get(key)
        if container is not None and container._ready:
            try:
                container.reload()
                if container.status != "running":
                    _remove_container(container)
                    _containers.pop(key, None)
                    container = None
            except Exception as error:
                raise RuntimeError(f"Could not inspect runtime container: {error}") from error
        if container is None:
            client = workload = None
            from ministack.core.container_reaper import own_labels

            labels = own_labels("agentcore", **{
                "ministack.agentcore.runtime": runtime["agentRuntimeId"],
                "ministack.agentcore.runtime-version": runtime["agentRuntimeVersion"],
                "ministack.agentcore.account": key[0],
                "ministack.agentcore.region": key[1],
                **({"ministack.agentcore.session": key[4]} if key[4] else {})})
            try:
                import docker
                client = _docker_client() or docker.from_env(timeout=60)
                environment = dict(runtime.get("environmentVariables") or {})
                run_kwargs = {
                    "environment": environment,
                    "labels": labels,
                }
                from ministack.services import lambda_svc
                isolated = _isolated(runtime)
                if not isolated:
                    network, hosts_address, hosts_mapped = _runtime_network(client, run_kwargs, key[0])
                # Under USE_SSL the container trusts the gateway's certificate, as a Lambda container does.
                trust_copies = []
                lambda_svc._wire_cognito_issuer_host(run_kwargs, environment, [], copies=trust_copies, isolated=isolated)
                from ministack.services import ecr
                run_image = image
                if ecr._held_image(image) is not None:
                    # An image in this MiniStack's ECR is loaded from it, never pulled from the real registry.
                    run_image = ecr.load_held_image(client, image)
                    if run_image is None:
                        raise RuntimeError("not found in this MiniStack's ECR for the host platform")
                storage_path = _session_storage_path(runtime) if key[4] else None
                if storage_path:
                    run_kwargs["mounts"] = [_session_storage_mount(client, key, storage_path, labels)]
                if isolated:
                    workload = _attach_session(client, runtime, run_kwargs)
                try:
                    container = client.containers.create(run_image, **run_kwargs)
                except docker.errors.ImageNotFound:
                    client.images.pull(run_image)
                    container = client.containers.create(run_image, **run_kwargs)
                if workload:
                    container._vpc_workload = workload
                    workload.container = container
                for target, source in trust_copies:
                    lambda_svc._docker_cp_file(container, source, target)
                if storage_path:
                    _open_session_storage(container, storage_path)
                container._vpc_active = 0
                container._ready_lock = threading.Lock()
                container._ready_error = None
                container._ready = False
                container.start()
                container._ready_deadline = time.monotonic() + _STARTUP_TIMEOUT
                container.reload()
                if workload:
                    url = workload
                elif network:
                    address = container.attrs["NetworkSettings"]["Networks"][network]["IPAddress"]
                    if not address:
                        raise RuntimeError("Container has no address on MiniStack's network")
                    url = f"http://{address}:8080/invocations"
                else:
                    bindings = container.attrs["NetworkSettings"]["Ports"]["8080/tcp"]
                    if not bindings:
                        raise RuntimeError("Container port 8080 was not published")
                    url = f"http://127.0.0.1:{bindings[0]['HostPort']}/invocations"
                container._ministack_invocations_url = url
                lifecycle = runtime.get("lifecycleConfiguration")
                lifecycle = lifecycle if isinstance(lifecycle, dict) else {}
                max_lifetime = _session_seconds(lifecycle.get("maxLifetime"), _DEFAULT_MAX_SESSION_LIFETIME)
                container._ministack_max_lifetime = max_lifetime
                container._ministack_idle_timeout = _session_seconds(
                    lifecycle.get("idleRuntimeSessionTimeout"), min(_DEFAULT_IDLE_SESSION_TIMEOUT, max_lifetime))
                container._ministack_started = _session_clock()
                _containers[key] = container
                if isolated:
                    _ensure_vpc_expiry()
                else:
                    emulated_hosts.track(container, hosts_address, key[0], hosts_mapped)
            except Exception as error:
                if container is not None:
                    _remove_container(container)
                elif client is not None:
                    if workload:
                        workload.close()
                    _remove_orphan_containers(client, labels)
                raise RuntimeError(f"Could not start runtime image {image}: {error}") from error
        container._ministack_last_used = _session_clock()
        if key in _session_storage:
            _session_storage[key][1] = container._ministack_last_used
        return container


def _during_session(container, call, *args):
    """An invocation stays active until the last response or command byte."""
    if container is None:
        return call(*args)
    with _container_lock:
        container._vpc_active += 1

    def release():
        with _container_lock:
            container._ministack_last_used = _session_clock()
            container._vpc_active -= 1

    try:
        status, headers, body = call(*args)
    except Exception:
        release()
        raise
    if not isinstance(body, StreamingResponse):
        release()
        return status, headers, body

    async def stream(send, receive):
        try:
            await body.runner(send, receive)
        finally:
            release()

    return status, headers, StreamingResponse(stream)


def _invoke_container(url, body, headers, content_type, session_id):
    """Forward only invocation data, never the caller's AWS credentials."""
    forwarded_headers = {
        "Content-Type": content_type,
        "x-amzn-bedrock-agentcore-runtime-session-id": session_id,
    }
    forwarded_headers.update({name: headers[name] for name in _WORKER_REQUEST_HEADERS if name in headers})
    if isinstance(url, vpc_network.Workload):
        try:
            response = vpc_service.Response(url.holder, "/invocations", body or b"", forwarded_headers,
                                            3600, vpc_service.MAX_BODY, on_socket=_invocation_socket.get())
            if not 200 <= response.status < 300:
                response.close()
                return error_response_json("RuntimeClientError", f"Received error ({response.status}) from runtime.", 424)
        except Exception as error:
            logger.warning("Isolated runtime unavailable: %s", error)
            return error_response_json("RuntimeClientError", "AgentCore runtime container is unavailable", 424)
    else:
        request = urllib.request.Request(
            url, data=body or b"", method="POST",
            headers=forwarded_headers,
        )
        try:
            response = _local_open(request, timeout=vpc_service.HEADER_TIMEOUT)
        except urllib.error.HTTPError as error:
            error.close()
            return error_response_json("RuntimeClientError",
                                       f"Received error ({error.code}) from runtime.", 424)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            logger.warning("AgentCore container unavailable: %s", error)
            return error_response_json("RuntimeClientError",
                                       "AgentCore runtime container is unavailable", 424)

    out_headers = {
        "Content-Type": response.headers.get("Content-Type", "application/octet-stream"),
        "x-amzn-bedrock-agentcore-runtime-session-id": session_id,
    }
    out_headers.update({name: response.headers[name] for name in _WORKER_RESPONSE_HEADERS
                        if name in response.headers})
    if "Content-Length" in response.headers:
        out_headers["Content-Length"] = response.headers["Content-Length"]

    async def _stream(send, receive):
        try:
            while chunk := await asyncio.to_thread(response.read1, 64 * 1024):
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
        except Exception:
            logger.exception("AgentCore container response stream failed")
        else:
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            response.close()

    return response.status, out_headers, StreamingResponse(_stream)


_SESSION_ID_LENGTH = (33, 256)  # runtimeSessionId, botocore bedrock-agentcore service model
_COMMAND_MAX_BYTES = 65536
_COMMAND_DEFAULT_TIMEOUT = 300
_COMMAND_TIMEOUT_RANGE = (1, 3600)


def _session_id_error(headers):
    session_id = headers.get("x-amzn-bedrock-agentcore-runtime-session-id")
    low, high = _SESSION_ID_LENGTH
    if not session_id or not low <= len(session_id) <= high:
        return None, _validation(
            f"Value at 'runtimeSessionId' failed to satisfy constraint: "
            f"Member must have length between {low} and {high}")
    return session_id, None


def _runtime_for_session_call(runtime_arn, query_params):
    """The runtime version a session call targets, or a 404 response."""
    runtime, owner_account, owner_region = _find_runtime(runtime_arn)
    if runtime is None:
        return None, None, None, _not_found(f"Agent runtime {runtime_arn} not found")
    qualifier = agentcore_qualifier(query_params)
    endpoint = _endpoint_for_qualifier(runtime, owner_account, owner_region, qualifier)
    if qualifier and endpoint is None:
        return None, None, None, _not_found(f"Agent runtime endpoint {qualifier} not found")
    version = (endpoint or {}).get("liveVersion") or runtime["agentRuntimeVersion"]
    selected = _runtime_versions(runtime).get(str(version))
    if selected is None:
        return None, None, None, _not_found(
            f"Agent runtime version {version} for runtime {runtime['agentRuntimeId']} not found")
    return selected, owner_account, owner_region, None


def _deny_unless_authorized(runtime, owner_account, owner_region, runtime_arn, action, headers, query_params):
    """The cross-account and resource-policy gate InvokeAgentRuntime applies, for the session operations."""
    from ministack.app import AUTH
    from ministack.core.iam_evaluator import caller_arn, pin_request_caller
    pin_request_caller(headers, query_params or {})
    qualifier = agentcore_qualifier(query_params)
    if AUTH and not _resource_policy_allows_invocation(
        runtime, owner_account, owner_region, qualifier, headers, query_params, action=action
    ):
        return error_response_json(
            "AccessDeniedException",
            f"User: {caller_arn()} is not authorized to perform: {action} on resource: {runtime_arn}",
            403,
        )
    return None


def _invoke_agent_runtime_command(runtime_arn, headers, body, query_params=None):
    """InvokeAgentRuntimeCommand: run a command in the session's container, streamed as an eventstream.

    A real AWS recording shows no shell: the command is split on whitespace and exec'd, so `;`, `|` and `$VAR` reach
    the program as plain arguments. Quote handling was not recorded, so there is none here."""
    session_id, error = _session_id_error(headers)
    if error:
        return error
    try:
        request = json.loads(body) if body else {}
    except (ValueError, TypeError):
        request = None
    if not isinstance(request, dict):
        return _validation("Request body must be a JSON object")
    command = request.get("command")
    if not isinstance(command, str) or not 1 <= len(command.encode("utf-8")) <= _COMMAND_MAX_BYTES:
        return _validation(f"Value at 'command' failed to satisfy constraint: "
                           f"Member must have length between 1 and {_COMMAND_MAX_BYTES}")
    timeout = request.get("timeout", _COMMAND_DEFAULT_TIMEOUT)
    low, high = _COMMAND_TIMEOUT_RANGE
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not low <= timeout <= high:
        return _validation(f"Value at 'timeout' failed to satisfy constraint: "
                           f"Member must be between {low} and {high}")

    argv = command.split()
    if not argv:
        return _validation("Value at 'command' failed to satisfy constraint: Member must contain a command")

    runtime, owner_account, owner_region, error = _runtime_for_session_call(runtime_arn, query_params)
    if error:
        return error
    denied = _deny_unless_authorized(runtime, owner_account, owner_region, runtime_arn,
                                     "bedrock-agentcore:InvokeAgentRuntimeCommand", headers, query_params)
    if denied:
        return denied
    artifact = runtime.get("agentRuntimeArtifact", {}).get("containerConfiguration", {})
    if not artifact.get("containerUri") or _docker_client() is None:
        return error_response_json(
            "RuntimeClientError", "Commands run in the runtime's container, which needs Docker access", 424)

    with request_scope(owner_account, owner_region):
        try:
            container = _runtime_container(runtime, session_id)
            token = new_uuid()
            api = _docker_client().api
            exec_id = api.exec_create(
                container.id, argv,
                environment={_EXEC_TOKEN_VAR: token}, stdout=True, stderr=True)["Id"]
            output = iter(api.exec_start(exec_id, stream=True, demux=True))
        except Exception as error:
            logger.warning("AgentCore command could not start: %s", error)
            return error_response_json("RuntimeClientError", f"Could not run the command: {error}", 424)

    out_headers = {
        "Content-Type": "application/vnd.amazon.eventstream",
        "x-amzn-bedrock-agentcore-runtime-session-id": session_id,
    }
    out_headers.update({name: headers[name] for name in _WORKER_RESPONSE_HEADERS if name in headers})
    stream = StreamingResponse(_command_stream(api, exec_id, output, token, container.id, timeout))
    return _during_session(container if getattr(container, "_vpc_workload", None) else None, lambda: (200, out_headers, stream))


_EXEC_TOKEN_VAR = "MINISTACK_EXEC_ID"
# Every process of the command inherits the token, so the kill reaches children too.
_KILL_BY_TOKEN = ('for p in /proc/[0-9]*; do grep -qaF "%s=%%s" $p/environ 2>/dev/null '
                  '&& kill -9 ${p#/proc/}; done') % _EXEC_TOKEN_VAR


def _command_stream(api, exec_id, output, token, container_id, timeout):
    from ministack.services.bedrock_agent_runtime import _es_event

    async def _stream(send, receive):
        async def emit(event):
            await send({"type": "http.response.body", "body": _es_event("chunk", event), "more_body": True})

        status = "COMPLETED"
        deadline = time.monotonic() + timeout
        try:
            await emit({"contentStart": {}})
            while True:
                try:
                    item = await asyncio.wait_for(
                        asyncio.to_thread(next, output, None), max(deadline - time.monotonic(), 0))
                except asyncio.TimeoutError:
                    status = "TIMED_OUT"
                    kill = api.exec_create(
                        container_id, ["/bin/sh", "-c", _KILL_BY_TOKEN % token])
                    await asyncio.to_thread(api.exec_start, kill["Id"])
                    break
                if item is None:
                    break
                stdout, stderr = item
                if stdout:
                    await emit({"contentDelta": {"stdout": stdout.decode("utf-8", "replace")}})
                if stderr:
                    await emit({"contentDelta": {"stderr": stderr.decode("utf-8", "replace")}})
            if status == "TIMED_OUT":
                exit_code = -1  # recorded on AWS
            else:
                exit_code = (await asyncio.to_thread(api.exec_inspect, exec_id)).get("ExitCode")
            await emit({"contentStop": {"exitCode": exit_code, "status": status}})
        except Exception:
            logger.exception("AgentCore command stream failed")
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    return _stream


def _stop_runtime_session(runtime_arn, headers, body, query_params=None):
    """StopRuntimeSession: end the session's container. Only its session storage is kept, for the next call."""
    session_id, error = _session_id_error(headers)
    if error:
        return error
    runtime, owner_account, owner_region, error = _runtime_for_session_call(runtime_arn, query_params)
    if error:
        return error
    denied = _deny_unless_authorized(runtime, owner_account, owner_region, runtime_arn,
                                     "bedrock-agentcore:StopRuntimeSession", headers, query_params)
    if denied:
        return denied
    with request_scope(owner_account, owner_region), _container_lock:
        prefix = _container_key(runtime["agentRuntimeId"], "")[:3]
        keys = [key for key in _containers if key[:3] == prefix and key[4] == session_id]
        if not keys:
            return _not_found(f"Runtime session {session_id} not found")
        for key in keys:
            _remove_container(_containers.pop(key))
    return 200, {"Content-Type": "application/json",
                 "x-amzn-bedrock-agentcore-runtime-session-id": session_id}, b""


# ---------------------------------------------------------------------------
# Data plane — Code Interpreter sessions on custom code interpreters
# ---------------------------------------------------------------------------
# AWS runs each session in its own microVM; here each session is one Docker container of
# AGENTCORE_CODE_INTERPRETER_IMAGE. AWS publishes no image of its managed environment, so the default
# only carries what commands there rely on: a shell, Python 3 and Node.js. The session's user, working
# directory, terminal output and every message below are what a real AWS session answered.

# A host name MiniStack advertises (MINISTACK_HOST): a VPC session resolves it to MiniStack on its own network.
_CI_ALIAS_RE = re.compile(r"(?=.*[a-z])[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
_CI_DEFAULT_IMAGE = "public.ecr.aws/docker/library/node:24-bookworm"
_CI_USER = "991:991"
_CI_HOME = "/opt/amazon/genesis1p-tools/var"
_CI_DEFAULT_TIMEOUT = 900
_CI_TIMEOUT_RANGE = (1, 28800)
_CI_NAME_LENGTH = (1, 100)
_CI_SESSION_ID_RE = re.compile(r"[0-9a-zA-Z]{1,40}")
_CI_CLIENT_TOKEN_RE = re.compile(r"[a-zA-Z0-9](-*[a-zA-Z0-9]){0,256}")
_CI_TOOLS = ("executeCode", "executeCommand", "readFiles", "listFiles", "removeFiles", "writeFiles",
             "startCommandExecution", "getTask", "stopTask")
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _ci_clock():
    return time.time()


def _ci_session_id():
    """26 characters of Crockford base32 (a millisecond timestamp, then 80 random bits), the form AWS answers."""
    value = (int(_ci_clock() * 1000) << 80) | secrets.randbits(80)
    return "".join(_CROCKFORD[(value >> shift) & 31] for shift in range(125, -1, -5))


def _ci_key(session_id):
    return get_account_id(), get_region(), session_id


def _ci_remove_network(network):
    """Take MiniStack off a VPC session's network, then remove it."""
    try:
        network.disconnect(network._ministack_member, force=True)
    except Exception as error:
        logger.debug("code interpreter: could not disconnect MiniStack from %s: %s", network.name, error)
    try:
        network.remove()
    except Exception as error:
        logger.warning("code interpreter: could not remove network %s: %s", network.name, error)


def _ci_remove(container):
    """A session's container, and its VPC network when it has one."""
    _remove_container(container)
    network = getattr(container, "_ministack_network", None)
    if network is not None:
        _ci_remove_network(network)


def _ci_end(record, key):
    """Terminate one session: its container and its tasks go, its record stays (AWS still lists it)."""
    record["status"] = "TERMINATED"
    record["lastUpdatedAt"] = now_iso()
    container = _ci_containers.pop(key, None)
    if container is not None:
        _ci_remove(container)
    _ci_tasks.pop(key, None)


def _ci_expire(*, isolated_only=False):
    """sessionTimeoutSeconds is a time-to-live from the start, whatever the activity. Runs on each AgentCore call."""
    now = _ci_clock()
    with _container_lock:
        for key, record in _ci_sessions.all_items():
            if isolated_only and not getattr(_ci_containers.get(key), "_vpc_workload", None):
                continue
            if record["status"] == "READY" and now >= record["_expiresAt"]:
                _ci_end(record, key)


def _ci_any_expired():
    now = _ci_clock()
    return any(record["status"] == "READY" and now >= record["_expiresAt"] for record in _ci_sessions.all_values())


def _ci_forget_sessions(code_interpreter_id):
    with _container_lock:
        for session_id, record in _ci_sessions.items():
            if record["codeInterpreterIdentifier"] == code_interpreter_id:
                key = _ci_key(session_id)
                container = _ci_containers.pop(key, None)
                if container is not None:
                    _ci_remove(container)
                _ci_tasks.pop(key, None)
                _ci_sessions.pop(session_id, None)


def _ci_interpreter(code_interpreter_id):
    error = _check_code_interpreter_id(code_interpreter_id)
    if error:
        return None, error
    record = _code_interpreters.get(code_interpreter_id)
    if record is None:
        return None, _code_interpreter_not_found(code_interpreter_id)
    return record, None


def _ci_session_arg(query_params):
    session_id = _agentcore_query_value(query_params, "sessionId")
    if not isinstance(session_id, str) or not _CI_SESSION_ID_RE.fullmatch(session_id):
        return None, _validation(
            f"1 validation error detected: Value '{session_id}' at 'sessionId' failed to satisfy constraint: "
            f"Member must satisfy regular expression pattern: {_CI_SESSION_ID_RE.pattern}")
    return session_id, None


def _ci_session_for(code_interpreter_id, session_id):
    record = _ci_sessions.get(session_id)
    return record if record and record["codeInterpreterIdentifier"] == code_interpreter_id else None


def _ci_root_exec(client, container, script):
    exec_id = client.api.exec_create(container.id, ["/bin/sh", "-c", script], user="0")["Id"]
    output = client.api.exec_start(exec_id) or b""
    return client.api.exec_inspect(exec_id).get("ExitCode"), output.decode("utf-8", "replace")


# Keep an open descriptor through Docker's temporary mounts for put_archive.
# Arm autoclear immediately so even killing the helper releases an unused loop.
_CI_DISK_SETUP = """
truncate -s 10G /disk/image
mkfs.ext4 -q -m0 -O ^has_journal -E lazy_itable_init=1,nodiscard /disk/image
for attempt in 1 2 3 4 5; do
    n=$(python -c 'import fcntl; print(fcntl.ioctl(open("/dev/loop-control", "rb"), 0x4C82))')
    dev=/dev/loop$n
    [ -b "$dev" ] || mknod "$dev" b 7 "$n"
    if losetup "$dev" /disk/image; then
        exec 9<>"$dev"
        losetup -d "$dev"
        mknod /disk/device b 7 "$n"
        exec sleep 180
    fi
done
exit 1
"""


def _ci_disk(client, labels):
    import docker

    image = vpc_network._own_image(client)
    labels = {**labels, "ministack.agentcore.disk-helper": "true"}
    volume = helper = None
    try:
        volume = client.volumes.create(labels=labels)
        helper = client.containers.create(
            image, entrypoint=["/bin/sh", "-ec"], command=[_CI_DISK_SETUP],
            privileged=True, network_mode="none", labels=labels, healthcheck={"test": ["NONE"]},
            volumes={volume.name: {"bind": "/disk", "mode": "rw"}})
        helper.start()
        code, _ = helper.exec_run(["sh", "-c", "until [ -b /disk/device ]; do sleep 0.1; done"])
        if code != 0:
            raise RuntimeError("loop device unavailable")
        driver = docker.types.DriverConfig("local", {
            "type": "ext4", "device": volume.attrs["Mountpoint"] + "/device"})
        mount = docker.types.Mount(_CI_HOME, None, type="volume", no_copy=True, labels=labels, driver_config=driver)
        return helper, volume, mount
    except Exception:
        if helper is None:
            _remove_orphan_containers(client, labels)
        if volume is not None:
            _ci_release_disk(helper, volume)
        else:
            container_reaper.reap_volumes(client, "agentcore", labels=[
                f"{key}={value}" for key, value in labels.items() if key.startswith("ministack.agentcore.")])
        raise


def _ci_release_disk(helper, volume):
    if helper is not None:
        try:
            helper.exec_run(["sh", "-c", "if [ -b /disk/device ]; then losetup -d /disk/device; fi"])
        except Exception:
            logger.debug("Code Interpreter disk helper already exited", exc_info=True)
        _remove_container(helper)
    try:
        volume.remove()
    except Exception:
        logger.exception("Could not remove Code Interpreter disk image")


def _ci_start_container(interpreter, session_id):
    client = _docker_client()
    if client is None:
        raise RuntimeError("code interpreter sessions run in Docker containers, which need Docker access")
    import docker

    image = apply_image_prefix(os.environ.get("AGENTCORE_CODE_INTERPRETER_IMAGE") or _CI_DEFAULT_IMAGE)
    labels = container_reaper.own_labels("agentcore", **{
        "ministack.agentcore.code-interpreter": interpreter["codeInterpreterId"],
        "ministack.agentcore.code-interpreter-session": session_id,
        "ministack.agentcore.account": get_account_id(),
        "ministack.agentcore.region": get_region()})
    environment = {}
    run_kwargs = {"entrypoint": ["/bin/sh", "-c"], "command": ["while :; do sleep 3600; done"],
                  "labels": labels, "init": True, "environment": environment}
    self_container = ministack_network = None
    try:
        self_container = client.containers.get(os.environ.get("HOSTNAME", ""))
        self_container.reload()
        ministack_network = next(iter(self_container.attrs["NetworkSettings"]["Networks"]), None)
    except Exception:
        self_container = None  # MiniStack is running directly on the host.
    # PUBLIC reaches the internet. A VPC session reaches S3 through the customer's VPC (an endpoint or a NAT): here
    # its own internal network holds only it and MiniStack, under MiniStack's advertised name, and no other container
    # or the internet. A SANDBOX session gets no network, and so does a VPC one when MiniStack runs on the host.
    mode = interpreter.get("networkConfiguration", {}).get("networkMode")
    session_network = workload = None
    isolated = _isolated(interpreter)
    if mode == "PUBLIC":
        network = os.environ.get("DOCKER_NETWORK") or ministack_network
        if network:
            run_kwargs["network"] = network
    elif mode == "VPC" and not isolated and self_container is not None:
        host = os.environ.get("MINISTACK_HOST", "").strip().lower().rsplit(":", 1)[0]
        aliases = ["ministack"] + ([host] if _CI_ALIAS_RE.fullmatch(host) and host not in ("ministack", "localhost") else [])
        session_network = client.networks.create(f"ministack-ci-{session_id.lower()}", driver="bridge",
                                                 internal=True, labels=labels)
        session_network._ministack_member = self_container.id
        try:
            session_network.connect(self_container, aliases=aliases)
        except Exception:
            _ci_remove_network(session_network)
            raise
        run_kwargs["network"] = session_network.name
    elif not isolated:
        run_kwargs["network_mode"] = "none"
    # Under USE_SSL the session trusts the gateway's certificate, as a Lambda container does.
    from ministack.services import lambda_svc
    trust_copies = []
    lambda_svc._wire_cognito_issuer_host(run_kwargs, environment, [], copies=trust_copies, isolated=isolated)
    container = None
    try:
        if isolated:
            workload = _attach_session(client, interpreter, run_kwargs, interpreter=True)
        run_kwargs["labels"] = {**labels, "ministack.agentcore.session-container": "true"}
        disk = None
        try:
            if self_container is None:
                raise RuntimeError("MiniStack is running outside Docker")
            disk = _ci_disk(client, labels)
            run_kwargs["mounts"] = [disk[2]]
        except Exception as exc:
            logger.warning("Code Interpreter using shared disk: %s", exc)
        while True:
            copying = False
            try:
                try:
                    container = client.containers.create(image, **run_kwargs)
                except docker.errors.ImageNotFound:
                    client.images.pull(image)
                    container = client.containers.create(image, **run_kwargs)
                copying = True
                for target, source in trust_copies:
                    lambda_svc._docker_cp_file(container, source, target)
                copying = False
                container.start()
                break
            except Exception as exc:
                if not disk or (copying and "mount" not in str(exc).lower()):
                    raise
                if container is not None:
                    _remove_container(container)
                    container = None
                else:
                    _remove_orphan_containers(client, run_kwargs["labels"])
                logger.warning("Code Interpreter using shared disk: %s", exc)
                run_kwargs.pop("mounts")
            finally:
                if disk:
                    _ci_release_disk(*disk[:2])
                    disk = None
        code, output = _ci_root_exec(client, container, (
            f"mkdir -p {_CI_HOME} && " +
            (f"rmdir {_CI_HOME}/lost+found && " if "mounts" in run_kwargs else "") +
            f"chown {_CI_USER} {_CI_HOME} && "
            "if [ -x /bin/bash ]; then echo /bin/bash; else echo /bin/sh; fi"))
        if code != 0:
            raise RuntimeError(f"could not prepare the session directory: {output.strip()}")
        container._ministack_shell = output.strip().splitlines()[-1]
        container._ministack_network = session_network
        if workload:
            container._vpc_workload = workload
    except Exception:
        if container is not None:
            _remove_container(container)
        else:
            _remove_orphan_containers(client, run_kwargs["labels"])
        if workload:
            workload.close()
        if session_network is not None:
            _ci_remove_network(session_network)
        raise
    return container


def _ci_started(record):
    return {key: record[key] for key in ("codeInterpreterIdentifier", "sessionId", "createdAt")}


def _start_code_interpreter_session(code_interpreter_id, body):
    interpreter, error = _ci_interpreter(code_interpreter_id)
    if error:
        return error
    data = _parse_body(body)
    name = data.get("name")
    low, high = _CI_NAME_LENGTH
    if name is not None and (not isinstance(name, str) or not low <= len(name) <= high):
        return _validation(f"1 validation error detected: Value at 'name' failed to satisfy constraint: "
                           f"Member must have length between {low} and {high}")
    timeout = data.get("sessionTimeoutSeconds", _CI_DEFAULT_TIMEOUT)
    low, high = _CI_TIMEOUT_RANGE
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not low <= timeout <= high:
        return _validation(f"1 validation error detected: Value '{timeout}' at 'sessionTimeoutSeconds' failed to "
                           f"satisfy constraint: Member must have value between {low} and {high}")
    token = data.get("clientToken")
    if token is not None and (not isinstance(token, str) or not 33 <= len(token) <= 256
                              or not _CI_CLIENT_TOKEN_RE.fullmatch(token)):
        return _validation("1 validation error detected: Value at 'clientToken' failed to satisfy constraint: "
                           "Member must have length between 33 and 256")
    request = json.dumps({"codeInterpreterIdentifier": code_interpreter_id, "name": name,
                          "sessionTimeoutSeconds": timeout, "certificates": data.get("certificates"),
                          "filesystemConfigurations": data.get("filesystemConfigurations")}, sort_keys=True)
    with _container_lock:
        _ci_expire()
        if token is not None:
            for existing in _ci_sessions.values():
                if existing.get("_clientToken") == token:
                    if existing["_request"] != request:
                        return _conflict("Same client token used with different request parameters for "
                                         f"resource id: {existing['sessionId']}")
                    return json_response(_ci_started(existing))
        session_id = _ci_session_id()
        try:
            container = _ci_start_container(interpreter, session_id)
        except Exception as error:
            logger.warning("Code interpreter session could not start: %s", error)
            return error_response_json("InternalServerException",
                                       f"Could not start the code interpreter session: {error}", 500)
        now = now_iso()
        record = {
            "codeInterpreterIdentifier": code_interpreter_id,
            "sessionId": session_id,
            **({"name": name} if name is not None else {}),
            "createdAt": now,
            "lastUpdatedAt": now,
            "sessionTimeoutSeconds": timeout,
            "status": "READY",
            **{field: copy.deepcopy(data[field]) for field in ("certificates", "filesystemConfigurations")
               if data.get(field)},
            "_expiresAt": _ci_clock() + timeout,
            "_clientToken": token,
            "_request": request,
        }
        _ci_sessions[session_id] = record
        _ci_containers[_ci_key(session_id)] = container
        _ci_tasks[_ci_key(session_id)] = {}
        if _isolated(interpreter):
            _ensure_vpc_expiry()
    return json_response(_ci_started(record))


def _get_code_interpreter_session(code_interpreter_id, query_params):
    _, error = _ci_interpreter(code_interpreter_id)
    if error:
        return error
    session_id, error = _ci_session_arg(query_params)
    if error:
        return error
    _ci_expire()
    record = _ci_session_for(code_interpreter_id, session_id)
    if record is None:
        return _not_found(f"Session not found: {session_id}")
    return json_response({key: value for key, value in record.items()
                          if not key.startswith("_") and key != "lastUpdatedAt"})


def _list_code_interpreter_sessions(code_interpreter_id, body):
    _, error = _ci_interpreter(code_interpreter_id)
    if error:
        return error
    data = _parse_body(body)
    status = data.get("status")
    if status not in (None, "READY", "TERMINATED"):
        return _validation("status must be READY or TERMINATED")
    _ci_expire()
    items = [{
        key: record[key] for key in ("codeInterpreterIdentifier", "sessionId", "name", "status",
                                     "createdAt", "lastUpdatedAt") if key in record
    } for record in _ci_sessions.values()
        if record["codeInterpreterIdentifier"] == code_interpreter_id and status in (None, record["status"])]
    page, error = _paginate_agentcore_results(
        items, {key: data[key] for key in ("maxResults", "nextToken") if key in data})
    if error:
        return error
    return json_response({"items": page["items"],
                          **({"nextToken": page["nextToken"]} if "nextToken" in page else {})})


def _stop_code_interpreter_session(code_interpreter_id, query_params):
    _, error = _ci_interpreter(code_interpreter_id)
    if error:
        return error
    session_id, error = _ci_session_arg(query_params)
    if error:
        return error
    with _container_lock:
        _ci_expire()
        record = _ci_session_for(code_interpreter_id, session_id)
        if record is None:
            return _not_found(f"Session not found: {session_id}")
        if record["status"] != "READY":
            return _conflict(f"Session already terminated: {session_id}")
        _ci_end(record, _ci_key(session_id))
    return json_response({"codeInterpreterIdentifier": code_interpreter_id, "sessionId": session_id,
                          "lastUpdatedAt": record["lastUpdatedAt"]})


def _ci_result(text, structured=None, is_error=False):
    result = {"content": [{"type": "text", "text": text}]}
    if structured is not None:
        result["structuredContent"] = structured
    result["isError"] = is_error
    return result


def _ci_archive(files):
    """A tar of the files under the session directory, parents included, owned by the session's user."""
    import io
    import posixpath
    import tarfile

    uid, gid = (int(part) for part in _CI_USER.split(":"))
    buffer = io.BytesIO()
    now = int(time.time())
    directories = sorted({parent for path, _ in files for parent in _ci_parents(posixpath.dirname(path))})
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for directory in directories:
            info = tarfile.TarInfo(directory)
            info.type, info.mode, info.uid, info.gid, info.mtime = tarfile.DIRTYPE, 0o755, uid, gid, now
            tar.addfile(info)
        for path, data in files:
            info = tarfile.TarInfo(path)
            info.size, info.mode, info.uid, info.gid, info.mtime = len(data), 0o644, uid, gid, now
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _ci_parents(directory):
    parts = [part for part in directory.split("/") if part]
    return ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]


def _ci_write_files(container, arguments):
    import posixpath

    content = arguments.get("content")
    if not isinstance(content, list):
        return _validation("content field is required in argument.")
    files = []
    for block in content:
        path = block.get("path") if isinstance(block, dict) else None
        normal = posixpath.normpath(path) if isinstance(path, str) and path else ""
        if (not normal or posixpath.isabs(path) or normal in (".", "..") or normal.startswith("../")):
            return _ci_result("Error executing tool write_files: Invalid file path: potential path traversal "
                              "detected", is_error=True)
        try:
            data = (base64.b64decode(block["blob"], validate=True) if "blob" in block
                    else str(block.get("text", "")).encode("utf-8"))
        except (ValueError, TypeError) as error:
            return _ci_result(f"Error executing tool write_files: {error}", is_error=True)
        files.append((normal, data))
    try:
        container.put_archive(_CI_HOME, _ci_archive(files))
    except Exception as error:
        return _ci_result(f"Error executing tool write_files: {error}", is_error=True)
    return _ci_result(f"Successfully wrote all {len(files)} files")


def _ci_run_task(api, exec_id, task):
    """Collect a command's terminal output, then settle the task unless stopTask already cancelled it."""
    started = time.monotonic()
    with _container_lock:
        if task["status"] == "submitted":
            task["status"] = "working"
    chunks = []
    exit_code = None
    try:
        for chunk in api.exec_start(exec_id, stream=True, tty=True):
            chunks.append(chunk)
        for _ in range(50):
            inspected = api.exec_inspect(exec_id)
            if not inspected.get("Running"):
                exit_code = inspected.get("ExitCode")
                break
            time.sleep(0.1)
    except Exception as error:
        logger.warning("Code interpreter command failed: %s", error)
        chunks.append(str(error).encode())
    with _container_lock:
        if task["status"] == "canceled":
            return
        task["output"] = b"".join(chunks).decode("utf-8", "replace")
        task["exitCode"] = exit_code
        task["executionTime"] = time.monotonic() - started
        task["status"] = "completed" if exit_code == 0 else "failed"


def _ci_start_command(container, tasks, arguments):
    command = arguments.get("command")
    if not isinstance(command, str) or not command:
        return _ci_result("Error executing tool start_command_execution: Command is required", is_error=True)
    api = _docker_client().api
    token = new_uuid()
    try:
        # A terminal, as on AWS: output arrives with CRLF line ends and stderr interleaved with stdout.
        exec_id = api.exec_create(
            container.id, [container._ministack_shell, "-c", command], tty=True, user=_CI_USER,
            workdir=_CI_HOME, environment={"HOME": _CI_HOME, _EXEC_TOKEN_VAR: token})["Id"]
    except Exception as error:
        return _ci_result(f"Error executing tool start_command_execution: {error}", is_error=True)
    task_id = new_uuid()
    task = {"status": "submitted", "token": token}
    with _container_lock:
        tasks[task_id] = task
    threading.Thread(target=_ci_run_task, args=(api, exec_id, task), daemon=True).start()
    return _ci_result("Successfully started a command execution task",
                      {"taskId": task_id, "taskStatus": "submitted", "stdout": "", "stderr": ""})


def _ci_get_task(tasks, arguments):
    task_id = arguments.get("taskId", "")
    with _container_lock:
        task = dict(tasks.get(task_id) or {})
    if not task:
        return _ci_result(f"Error executing tool get_task: Task not found: {task_id}", is_error=True)
    status = task["status"]
    if status not in ("completed", "failed"):
        return _ci_result(f"Task is {status}", {"taskStatus": status, "stdout": "", "stderr": ""})
    # AWS answers a failed command's output as stderr and a successful one's as stdout.
    output = task["output"]
    return _ci_result(output, {
        "taskStatus": status,
        "stdout": output if status == "completed" else "",
        "stderr": output if status == "failed" else "",
        "exitCode": task["exitCode"],
        "executionTime": task["executionTime"],
    }, is_error=status == "failed")


def _ci_stop_task(container, tasks, arguments):
    task_id = arguments.get("taskId", "")
    with _container_lock:
        task = tasks.get(task_id)
        if task is None:
            return _ci_result(f"Error executing tool stop_task: Task not found: {task_id}", is_error=True)
        if task["status"] not in ("submitted", "working"):
            return _ci_result("Error executing tool stop_task: Task cannot be canceled "
                              f"(current status: TaskStatus.{task['status'].upper()})", is_error=True)
        task["status"] = "canceled"
    try:
        api = _docker_client().api
        # As the session's user: root without CAP_SYS_PTRACE cannot read another user's /proc/<pid>/environ.
        kill = api.exec_create(container.id, ["/bin/sh", "-c", _KILL_BY_TOKEN % task["token"]], user=_CI_USER)
        api.exec_start(kill["Id"])
    except Exception:
        logger.exception("Could not stop a code interpreter command")
    return _ci_result("Successfully canceled a command execution task")


def _invoke_code_interpreter(code_interpreter_id, headers, body):
    from ministack.services.bedrock_agent_runtime import _es_event

    _, error = _ci_interpreter(code_interpreter_id)
    if error:
        return error
    data = _parse_body(body)
    name = data.get("name")
    if name not in _CI_TOOLS:
        return _validation(f"1 validation error detected: Value '{name}' at 'name' failed to satisfy constraint: "
                           f"Member must satisfy enum value set: [{', '.join(_CI_TOOLS)}]")
    arguments = data.get("arguments")
    arguments = arguments if isinstance(arguments, dict) else {}
    session_id = headers.get("x-amzn-code-interpreter-session-id")
    _ci_expire()
    with _container_lock:
        record = _ci_session_for(code_interpreter_id, session_id) if session_id else None
        if record is None:
            return _not_found(f"Session not found for code interpreter: {code_interpreter_id}")
        if record["status"] != "READY":
            return _validation(f"Code interpreter session {session_id} is not active")
        key = _ci_key(session_id)
        container = _ci_containers.get(key)
        tasks = _ci_tasks.setdefault(key, {})
    handler = {
        "writeFiles": lambda: _ci_write_files(container, arguments),
        "startCommandExecution": lambda: _ci_start_command(container, tasks, arguments),
        "getTask": lambda: _ci_get_task(tasks, arguments),
        "stopTask": lambda: _ci_stop_task(container, tasks, arguments),
    }.get(name)
    if handler is None:
        return error_response_json("InvalidAction", f"Code interpreter tool {name} is not supported", 400)
    result = handler()
    if not isinstance(result, dict):
        return result
    return 200, {"Content-Type": "application/vnd.amazon.eventstream",
                 "x-amzn-code-interpreter-session-id": session_id}, _es_event("result", result)


# ---------------------------------------------------------------------------
# Router — dispatch by rest-json HTTP method + path
# ---------------------------------------------------------------------------

async def handle_request(method, path, headers, body, query_params):
    if _ci_any_expired():
        await asyncio.to_thread(_ci_expire)
    inner = path.strip("/")
    if inner == "memories" and method == "POST":
        return _list_memories(body)
    if inner == "memories/create" and method == "POST":
        return _create_memory(body)
    if inner.startswith("memories/"):
        rest = inner[len("memories/"):]
        response = _memory_data_plane(method, rest, body)
        if response is not None:
            return response
        memory_id, _, op = unquote(rest).rpartition("/")
        handler = {("GET", "details"): lambda: _get_memory(memory_id, query_params),
                   ("PUT", "update"): lambda: _update_memory(memory_id, body),
                   ("DELETE", "delete"): lambda: _delete_memory(memory_id)}.get((method, op))
        if handler:
            if not _MEMORY_ID_RE.fullmatch(memory_id):
                return _validation(
                    f"1 validation error detected: Value '{memory_id}' at 'memoryId' failed to "
                    f"satisfy constraint: Member must satisfy regular expression pattern: "
                    f"{_MEMORY_ID_RE.pattern}")
            return handler()
    if inner == "code-interpreters":
        if method == "PUT":
            return _create_code_interpreter(body)
        if method == "POST":
            return _list_code_interpreters(query_params)
    if inner.startswith("code-interpreters/"):
        raw_id, _, sub = inner[len("code-interpreters/"):].partition("/")
        session_call = {
            ("PUT", "sessions/start"): lambda cid: _start_code_interpreter_session(cid, body),
            ("GET", "sessions/get"): lambda cid: _get_code_interpreter_session(cid, query_params),
            ("POST", "sessions/list"): lambda cid: _list_code_interpreter_sessions(cid, body),
            ("PUT", "sessions/stop"): lambda cid: _stop_code_interpreter_session(cid, query_params),
            ("POST", "tools/invoke"): lambda cid: _invoke_code_interpreter(cid, headers, body),
        }.get((method, sub))
        if session_call:
            return await asyncio.to_thread(session_call, unquote(raw_id))
        code_interpreter_id = unquote(inner[len("code-interpreters/"):])
        if method == "GET":
            return _get_code_interpreter(code_interpreter_id)
        if method == "DELETE":
            return _delete_code_interpreter(code_interpreter_id)
    if inner.startswith("resourcepolicy/"):
        resource_arn = unquote(inner[len("resourcepolicy/"):])
        if method == "PUT":
            return _put_resource_policy(resource_arn, body)
        if method == "GET":
            return _get_resource_policy(resource_arn)
        if method == "DELETE":
            return _delete_resource_policy(resource_arn)
        return error_response_json(
            "InvalidAction", f"Unsupported AgentCore request: {method} {path}", 400
        )

    # InvokeAgentRuntime, InvokeAgentRuntimeCommand and StopRuntimeSession: POST /runtimes/{agentRuntimeArn}/
    # {invocations|commands|stopruntimesession}. The ARN is one path label that carries literal '/' and ':', so
    # the IAM gate's parser splits it off by the suffix before anything splits on '/'.
    if method == "POST" and (route := agentcore_runtime_route(path)):
        operation = {"invocations": _invoke_agent_runtime, "commands": _invoke_agent_runtime_command,
                     "stopruntimesession": _stop_runtime_session}[route[0]]
        return await asyncio.to_thread(operation, route[1], headers, body, query_params)

    parts = [p for p in inner.split("/") if p]
    # All remaining AgentCore paths are rooted at /runtimes.
    if not parts or parts[0] != "runtimes":
        return error_response_json("InvalidAction",
                                   f"Unsupported AgentCore path: {path}", 400)

    n = len(parts)
    if n == 1:
        if method == "PUT":
            return _create_agent_runtime(body)
        if method == "POST":
            return _list_agent_runtimes(query_params)
    elif n == 2:
        runtime_id = unquote(parts[1])
        if method == "GET":
            return _get_agent_runtime(runtime_id, query_params)
        if method == "PUT":
            return _update_agent_runtime(runtime_id, body)
        if method == "DELETE":
            return _delete_agent_runtime(runtime_id)
    elif n == 3:
        seg = parts[2]
        runtime_id = unquote(parts[1])
        if seg == "versions" and method == "POST":
            return _list_agent_runtime_versions(runtime_id, query_params)
        if seg == "runtime-endpoints":
            if method == "PUT":
                return _create_agent_runtime_endpoint(runtime_id, body)
            if method == "POST":
                return _list_agent_runtime_endpoints(runtime_id, query_params)
    elif n == 4 and parts[2] == "runtime-endpoints":
        runtime_id = unquote(parts[1])
        endpoint_name = unquote(parts[3])
        if method == "GET":
            return _get_agent_runtime_endpoint(runtime_id, endpoint_name)
        if method == "PUT":
            return _update_agent_runtime_endpoint(runtime_id, endpoint_name, body)
        if method == "DELETE":
            return _delete_agent_runtime_endpoint(runtime_id, endpoint_name)

    return error_response_json("InvalidAction",
                               f"Unsupported AgentCore request: {method} {path}", 400)
