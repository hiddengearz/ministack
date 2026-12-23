# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
# Copies or substantial portions, including AI-assisted ports or rewrites, must retain this notice (see LICENSE).
"""AWS hostnames of the resources MiniStack emulates, for the containers it starts.

A workload calls an API Gateway API or a Lambda Function URL by its AWS name
(``<api-id>.execute-api.<region>.amazonaws.com``, ``<url-id>.lambda-url.<region>.on.aws``),
which public DNS resolves to AWS. A Lambda, ECS task or AgentCore runtime
container MiniStack starts gets the names of its own account's APIs and URLs as
hosts entries for MiniStack's address, and a running container gets the names
of ones created after it started. The gateway routes these names by the Host header.
"""

import concurrent.futures
import io
import ipaddress
import logging
import re
import tarfile
import threading
from urllib.parse import urlsplit

logger = logging.getLogger("emulated_hosts")

# Docker's name for the host's address in --add-host; the container's hosts file holds the address itself.
HOST_GATEWAY = "host-gateway"
_GATEWAY_NAME = "host.docker.internal"

# Only these shapes are ever written to a hosts file: one DNS label, then the service's own suffix.
_HOSTNAME_RES = (
    re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.execute-api\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?"),
    re.compile(r"[a-z0-9]{1,63}\.lambda-url\.[a-z0-9-]+\.on\.aws"),
)
_MAX_HOSTS_BYTES = 256 * 1024
_DOCKER_TIMEOUT_SECONDS = 10

# container id -> (account id, address)
_containers: dict = {}
_lock = threading.Lock()
# One worker: updates to a container never interleave, and no caller waits on Docker.
_worker = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="emulated-hosts")
_pending: list = []
_docker_api_cache: list = []


def is_emulated_hostname(name: str) -> bool:
    return any(pattern.fullmatch(name) for pattern in _HOSTNAME_RES)


def _execute_api_host(api_id: str, region: str) -> str:
    suffix = "amazonaws.com.cn" if region.startswith("cn-") else "amazonaws.com"
    return f"{api_id}.execute-api.{region}.{suffix}".lower()


def hostnames(account_id: str) -> "list[str]":
    """The AWS hostname of every API Gateway API and Function URL of ``account_id``, in every region."""
    from ministack.services import apigateway, apigateway_v1, lambda_svc

    names = set()
    for store in (apigateway_v1._rest_apis, apigateway._apis):
        for key, _api in store.all_items():
            if isinstance(key, tuple) and len(key) == 3 and key[0] == account_id:
                names.add(_execute_api_host(str(key[2]), str(key[1])))
    for key, cfg in lambda_svc._function_urls.all_items():
        if isinstance(key, tuple) and key[0] == account_id:
            names.add((urlsplit(cfg.get("FunctionUrl") or "").hostname or "").lower())
    return sorted(name for name in names if is_emulated_hostname(name))


def add_to(run_kwargs: dict, address: str, account_id: str) -> "list[str]":
    """Map ``account_id``'s emulated hostnames to ``address`` (an IP, or ``host-gateway``) in a container
    about to be created; returns the names, for ``track``."""
    hosts = run_kwargs.setdefault("extra_hosts", {})
    if address == HOST_GATEWAY:
        # Its line in the hosts file gives the address for names added later.
        hosts.setdefault(_GATEWAY_NAME, HOST_GATEWAY)
    names = hostnames(account_id)
    for name in names:
        hosts.setdefault(name, address)
    return names


def _docker_api():
    if not _docker_api_cache:
        import docker

        _docker_api_cache.append(docker.from_env(timeout=_DOCKER_TIMEOUT_SECONDS).api)
    return _docker_api_cache[0]


def _read_hosts(api, cid: str) -> "str | None":
    """The container's /etc/hosts, read through the Docker API rather than a tool in the image; None if too large."""
    stream, stat = api.get_archive(cid, "/etc/hosts")
    if int((stat or {}).get("size") or 0) > _MAX_HOSTS_BYTES:
        return None
    raw = bytearray()
    for chunk in stream:
        raw += chunk
        if len(raw) > _MAX_HOSTS_BYTES + 64 * 1024:
            return None
    with tarfile.open(fileobj=io.BytesIO(bytes(raw))) as tar:
        member = next((m for m in tar.getmembers() if m.isfile()), None)
        handle = tar.extractfile(member) if member is not None else None
        data = handle.read(_MAX_HOSTS_BYTES + 1) if handle is not None else b""
    return None if len(data) > _MAX_HOSTS_BYTES else data.decode("utf-8", "replace")


def _update(cid: str, address: str, names: "list[str]") -> None:
    api = _docker_api()
    current = _read_hosts(api, cid)
    if current is None:
        logger.debug("Container %s: /etc/hosts over %d bytes, not updated", cid, _MAX_HOSTS_BYTES)
        return
    listed, gateway_ips = set(), []
    for line in current.splitlines():
        fields = line.split()
        if len(fields) >= 2:
            listed.update(fields[1:])
            if _GATEWAY_NAME in fields[1:]:
                gateway_ips.append(fields[0])
    ip = gateway_ips[0] if address == HOST_GATEWAY and gateway_ips else address
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return
    missing = [name for name in names if name not in listed and is_emulated_hostname(name)]
    if not missing:
        return
    # /etc/hosts is a bind mount Docker will not replace through put_archive ("device or resource busy"),
    # so the validated lines are appended in place.
    exec_id = api.exec_create(cid, ["sh", "-c", 'printf "%s\\n" "$H" >> /etc/hosts'],
                              environment={"H": "\n".join(f"{ip}\t{name}" for name in missing)}, user="root")["Id"]
    api.exec_start(exec_id)
    exit_code = api.exec_inspect(exec_id).get("ExitCode")
    if exit_code != 0:
        logger.debug("Container %s: appending to /etc/hosts exited %s", cid, exit_code)


def _run_updates(targets: "list[tuple[str, str, list[str]]]") -> None:
    for cid, address, names in targets:
        try:
            _update(cid, address, names)
        except Exception as exc:
            if "No such container" in str(exc) or "is not running" in str(exc):
                with _lock:
                    _containers.pop(cid, None)
            else:
                logger.debug("Container %s: emulated hostnames not updated: %s", cid, exc)


def _schedule(targets) -> None:
    if not targets:
        return
    future = _worker.submit(_run_updates, targets)
    with _lock:
        _pending[:] = [f for f in _pending if not f.done()] + [future]


def track(container, address: str, account_id: str, mapped: "list[str]") -> None:
    """Keep a started container's hosts current; ``mapped`` is what ``add_to`` gave it."""
    with _lock:
        _containers[container.id] = (account_id, address)
    names = hostnames(account_id)
    if set(names) - set(mapped):
        _schedule([(container.id, address, names)])


def refresh(account_id: "str | None" = None) -> None:
    """Give the running containers of the account that owns a just-created API or Function URL its hostname."""
    if account_id is None:
        from ministack.core.responses import get_account_id

        account_id = get_account_id()
    with _lock:
        targets = [(cid, address) for cid, (owner, address) in _containers.items() if owner == account_id]
    if targets:
        names = hostnames(account_id)
        _schedule([(cid, address, names) for cid, address in targets])


def wait_for_updates(timeout: float = 30) -> None:
    """Block until the updates scheduled so far have run (for tests)."""
    with _lock:
        pending = list(_pending)
    concurrent.futures.wait(pending, timeout=timeout)
