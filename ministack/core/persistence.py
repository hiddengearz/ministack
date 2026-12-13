# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
# Copies or substantial portions, including AI-assisted ports or rewrites, must retain this notice (see LICENSE).
"""
State persistence for MiniStack services.
When PERSIST_STATE=1, service state is saved to STATE_DIR on shutdown
and reloaded on startup.
"""

import ast
import base64
import binascii
import hashlib
import json
import logging
import os

from ministack.core.responses import AccountRegionScopedDict, AccountScopedDict

logger = logging.getLogger("persistence")

PERSIST_STATE = os.environ.get("PERSIST_STATE", "0") == "1"
STATE_DIR = os.environ.get("STATE_DIR", "/tmp/ministack-state")

# On-disk state format versions. Files are wrapped as
#   {"__ministack_format__": N, "payload": <service state>}
# load_state refuses a file whose version is NEWER than this binary understands
# rather than mis-parsing it (the downgrade-corruption guard). Version 2 is the
# default and introduced region-scoped (AccountRegionScopedDict) stores.
# Services regionalized after v2 use version 3 so a v2 rollback refuses their
# incompatible snapshots. Legacy unwrapped files (implicit v1, account-scoped)
# still load and migrate. (U4)
STATE_FORMAT_VERSION = 2
# SSM is intentionally omitted: it was regionalized in v1.4.0 (03ff785)
# alongside the version machinery itself (98fdacc), so the v2 default already
# covers it; stamping v3 would only add needless rollback refusal.
SERVICE_STATE_FORMAT_VERSIONS = {
    "apigateway": 3,
    "apigateway_v1": 3,
    "appsync": 3,
    "appsync_events": 3,
    "autoscaling": 3,
    "backup": 3,
    "bedrock_agentcore": 3,
    "lambda_microvms": 3,
    "acm": 3,
    "alb": 3,
    "athena": 3,
    "elasticache": 3,
    "emr": 3,
    "eks": 3,
    "eventbridge": 3,
    "firehose": 3,
    "inspector2": 3,
    "iot": 3,
    "kinesis": 3,
    "kms": 3,
    "efs": 3,
    "glue": 3,
    "mediaconnect": 3,
    "pipes": 3,
    "s3files": 3,
    "scheduler": 3,
    "sns": 3,
    "batch": 3,
    "ecs": 3,
    "resource_groups": 3,
    "codebuild": 3,
    "codeartifact": 3,
    "codedeploy": 3,
    "route53resolver": 3,
    "cloudwatch_logs": 3,
    "ec2": 3,
    "ecr": 3,
    "cloudtrail": 3,
    "cognito": 3,
    "waf": 3,
    "mq": 3,
    "mwaa": 3,
    "opensearch": 3,
    "servicediscovery": 3,
    "ses": 3,
    "ses_v2": 3,
    "transfer": 3,
}


def _state_format_version(service: str) -> int:
    return SERVICE_STATE_FORMAT_VERSIONS.get(service, STATE_FORMAT_VERSION)


# Services whose state files from older releases may hold large ``__bytes__`` payloads inline (ECR kept every
# image layer in ecr.json as base64). load_state streams each payload over _SPILL_MIN_CHARS out to
# blob_dir(service)/<sha256 hex> before parsing, leaving {BLOB_REF_KEY: <hex>, "size": <bytes>} in its place,
# so a file too large to parse whole still loads. The service's load_persisted_state reads those markers.
SPILL_INLINE_BYTES = frozenset({"ecr"})
BLOB_REF_KEY = "__ministack_blob__"
_INLINE_BYTES = '{"__bytes__": "'
_SPILL_MIN_CHARS = 64 * 1024
_SPILL_CHUNK = 1 << 20


def blob_dir(service: str) -> str:
    """Directory of a service's content-addressed blob files, named by sha256 hex."""
    return os.path.join(STATE_DIR, f"{service}-blobs")


class _BlobSpill:
    """Decodes a base64 payload chunk by chunk into a blob file named by its sha256."""

    def __init__(self, directory):
        os.makedirs(directory, exist_ok=True)
        self.directory = directory
        self.tmp = os.path.join(directory, f".spill-{os.getpid()}-{id(self)}.tmp")
        self.file = open(self.tmp, "wb")
        self.hasher = hashlib.sha256()
        self.size = 0
        self.carry = ""

    def write(self, text):
        text = self.carry + text
        usable = len(text) // 4 * 4
        self.carry = text[usable:]
        data = base64.b64decode(text[:usable], validate=True)
        self.hasher.update(data)
        self.file.write(data)
        self.size += len(data)

    def finish(self):
        if self.carry:
            raise ValueError("truncated base64 payload")
        self.file.close()
        name = self.hasher.hexdigest()
        os.replace(self.tmp, os.path.join(self.directory, name))
        return name, self.size

    def discard(self):
        self.file.close()
        try:
            os.remove(self.tmp)
        except OSError:
            pass


def _spill_inline_bytes(service: str, path: str) -> None:
    """Stream large inline ``__bytes__`` payloads of *path* out to blob files and rewrite it with markers.

    Memory stays bounded by _SPILL_CHUNK and _SPILL_MIN_CHARS whatever the file's size. The file is left as it
    was when nothing is large enough to spill, or when it cannot be rewritten."""
    if os.path.getsize(path) <= _SPILL_MIN_CHARS:
        return
    tmp = path + ".spill.tmp"
    spill = None
    spilled = 0
    try:
        with open(path, encoding="utf-8") as src, open(tmp, "w", encoding="utf-8") as out:
            text = ""
            while True:
                at = text.find(_INLINE_BYTES)
                if at < 0:
                    chunk = src.read(_SPILL_CHUNK)
                    keep = max(0, len(text) - (len(_INLINE_BYTES) - 1))
                    out.write(text[:keep])
                    text = text[keep:] + chunk
                    if not chunk:
                        out.write(text)
                        break
                    continue
                out.write(text[:at])
                text = text[at + len(_INLINE_BYTES):]
                head, head_chars = [], 0
                while True:
                    end = text.find('"')
                    part = text if end < 0 else text[:end]
                    if spill is None:
                        head.append(part)
                        head_chars += len(part)
                        if head_chars > _SPILL_MIN_CHARS:
                            spill = _BlobSpill(blob_dir(service))
                            spill.write("".join(head))
                    else:
                        spill.write(part)
                    if end >= 0:
                        text = text[end + 1:]
                        break
                    text = src.read(_SPILL_CHUNK)
                    if not text:
                        raise ValueError("unterminated base64 payload")
                if spill is None:
                    out.write(_INLINE_BYTES + "".join(head) + '"')
                    continue
                name, size = spill.finish()
                spill = None
                spilled += 1
                # The payload's closing brace follows in the source text.
                out.write(f'{{"{BLOB_REF_KEY}": "{name}", "size": {size}')
            out.flush()
            os.fsync(out.fileno())
        if spilled:
            os.replace(tmp, path)
            logger.warning("Persistence: moved %d inline payloads of %s to %s", spilled, path, blob_dir(service))
    except (OSError, ValueError, binascii.Error) as e:
        logger.error("Persistence: could not move the inline payloads of %s out: %s", path, e)
        if spill is not None:
            spill.discard()
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def _json_default(obj):
    """JSON encoder fallback for scoped dicts, tuple keys, and bytes.

    Historically, several S3 (and other service) stores held raw request
    bodies as ``bytes``. ``json.dump`` raised ``TypeError`` and
    ``save_state`` silently swallowed the error, leaving ``${service}.json``
    absent on disk (issue #422). Bytes are now serialized as base64 inside a
    tagged dict so round-trip fidelity is preserved even for non-UTF-8
    payloads."""
    if isinstance(obj, AccountRegionScopedDict):
        # Serialize all accounts' and regions' data with string keys
        result = {}
        for k, v in obj._data.items():
            # k is (account_id, region, original_key) tuple
            result[f"{k[0]}\x00{k[1]}\x00{k[2]!r}"] = v
        return {"__account_region_scoped__": True, "data": result}
    if isinstance(obj, AccountScopedDict):
        # Serialize all accounts' data with string keys
        result = {}
        for k, v in obj._data.items():
            # k is (account_id, original_key) tuple
            result[f"{k[0]}\x00{k[1]!r}"] = v
        return {"__scoped__": True, "data": result}
    if isinstance(obj, (bytes, bytearray)):
        import base64
        return {"__bytes__": base64.b64encode(bytes(obj)).decode("ascii")}
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _json_object_hook(obj):
    """JSON decoder hook to restore scoped dicts and bytes from serialized form."""
    if obj.get("__account_region_scoped__"):
        arsd = AccountRegionScopedDict()
        for k, v in obj["data"].items():
            account_id, region, key_repr = k.split("\x00", 2)
            # Restore the original key (was serialized with repr())
            try:
                original_key = ast.literal_eval(key_repr)
            except (ValueError, SyntaxError):
                original_key = key_repr
            arsd._data[(account_id, region, original_key)] = v
        return arsd
    if obj.get("__scoped__"):
        asd = AccountScopedDict()
        for k, v in obj["data"].items():
            account_id, key_repr = k.split("\x00", 1)
            # Restore the original key (was serialized with repr())
            try:
                original_key = ast.literal_eval(key_repr)
            except (ValueError, SyntaxError):
                original_key = key_repr
            asd._data[(account_id, original_key)] = v
        return asd
    if "__bytes__" in obj:
        import base64
        return base64.b64decode(obj["__bytes__"])
    return obj


def save_state(service: str, data: dict) -> None:
    if not PERSIST_STATE:
        return
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        path = os.path.join(STATE_DIR, f"{service}.json")
        tmp = path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(
                    {"__ministack_format__": _state_format_version(service), "payload": data},
                    f, default=_json_default,
                )
                # On disk before the rename, or a host that stops right after shutdown keeps an empty file.
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            # Clean up temp file on any failure to avoid stale partial writes
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
        logger.info("Persistence: saved %s state to %s", service, path)
    except Exception as e:
        logger.error("Persistence: failed to save %s: %s", service, e)


def load_state(service: str) -> dict | None:
    if not PERSIST_STATE:
        return None
    path = os.path.join(STATE_DIR, f"{service}.json")
    if not os.path.exists(path):
        return None
    if service in SPILL_INLINE_BYTES:
        _spill_inline_bytes(service, path)
    try:
        with open(path) as f:
            data = json.load(f, object_hook=_json_object_hook)
        # Versioned wrapper (current format). A legacy file (no wrapper) is an
        # implicit v1 payload, returned as-is for backward-compatible migration.
        # A file from a NEWER binary is refused rather than mis-parsed — loading
        # it would corrupt state on downgrade. (U4)
        if isinstance(data, dict) and "__ministack_format__" in data:
            version = data.get("__ministack_format__")
            supported_version = _state_format_version(service)
            if isinstance(version, int) and version > supported_version:
                logger.error(
                    "Persistence: %s state is format v%s but this MiniStack only "
                    "understands v%s — refusing to load (downgrade not supported)",
                    service, version, supported_version,
                )
                return None
            data = data.get("payload")
        logger.info("Persistence: loaded %s state from %s", service, path)
        return data
    except (json.JSONDecodeError, OSError) as e:
        logger.error("Persistence: failed to load %s: %s", service, e)
        return None


def save_all(services: dict) -> None:
    """Save all service states. services = {name: get_state_fn}

    A service that returns None has nothing to save and is skipped. That is not
    the same as returning empty state: a module that failed to import has no
    state to report, and writing its empty dict would destroy whatever was
    persisted from the last run that worked.
    """
    for name, get_state in services.items():
        try:
            state = get_state()
        except Exception as e:
            logger.error("Persistence: error getting state for %s: %s", name, e)
            continue
        if state is None:
            logger.debug("Persistence: %s reported no state; leaving %s.json alone",
                         name, name)
            continue
        save_state(name, state)
