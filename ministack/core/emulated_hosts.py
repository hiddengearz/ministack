# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
# Copies or substantial portions, including AI-assisted ports or rewrites, must retain this notice (see LICENSE).
"""AWS hostnames of the resources MiniStack emulates, for the containers it starts.

A workload calls an API Gateway API or a Lambda Function URL by its AWS name
(``<api-id>.execute-api.<region>.amazonaws.com``, ``<url-id>.lambda-url.<region>.on.aws``),
which public DNS resolves to AWS. A Lambda, ECS task or AgentCore runtime
container MiniStack starts gets each such name as a hosts entry for MiniStack's
address, and a running container gets the names of APIs and URLs created after
it started. The gateway routes these names by the Host header.
"""

import logging
import threading
from urllib.parse import urlsplit

logger = logging.getLogger("emulated_hosts")

# Docker's name for the host's address in --add-host; the container's hosts file holds the address itself.
HOST_GATEWAY = "host-gateway"
_GATEWAY_NAME = "host.docker.internal"

_containers: dict = {}
_lock = threading.Lock()


def _execute_api_host(api_id: str, region: str) -> str:
    suffix = "amazonaws.com.cn" if region.startswith("cn-") else "amazonaws.com"
    return f"{api_id}.execute-api.{region}.{suffix}"


def hostnames() -> "list[str]":
    """The AWS hostname of every API Gateway API and Function URL, in every account and region."""
    from ministack.services import apigateway, apigateway_v1, lambda_svc

    names = set()
    for store in (apigateway_v1._rest_apis, apigateway._apis):
        for key, _api in store.all_items():
            if isinstance(key, tuple) and len(key) == 3:
                names.add(_execute_api_host(key[2], key[1]))
    for _key, cfg in lambda_svc._function_urls.all_items():
        host = urlsplit(cfg.get("FunctionUrl") or "").hostname
        if host:
            names.add(host)
    return sorted(names)


def add_to(run_kwargs: dict, address: str) -> "list[str]":
    """Map every emulated hostname to ``address`` (an IP, or ``host-gateway``) in a container about to be
    created; returns the names, for ``track``."""
    hosts = run_kwargs.setdefault("extra_hosts", {})
    if address == HOST_GATEWAY:
        # Its line in the hosts file gives the address for names added later.
        hosts.setdefault(_GATEWAY_NAME, HOST_GATEWAY)
    names = hostnames()
    for name in names:
        hosts.setdefault(name, address)
    return names


def _write_missing(container, address: str, names: "list[str]") -> None:
    current = container.exec_run(["cat", "/etc/hosts"]).output.decode("utf-8", "replace")
    listed, gateway_ips = set(), []
    for line in current.splitlines():
        fields = line.split()
        if len(fields) >= 2:
            listed.update(fields[1:])
            if _GATEWAY_NAME in fields[1:]:
                gateway_ips.append(fields[0])
    ips = gateway_ips[:1] if address == HOST_GATEWAY else [address]
    missing = [name for name in names if name not in listed]
    if not ips or not missing:
        return
    lines = current.splitlines() + [f"{ips[0]}\t{name}" for name in missing]
    result = container.exec_run(["sh", "-c", 'printf "%s\\n" "$H" > /etc/hosts'],
                                environment={"H": "\n".join(lines)}, user="root")
    if result.exit_code != 0:
        raise RuntimeError(f"writing /etc/hosts exited {result.exit_code}")


def track(container, address: str, mapped: "list[str] | None" = None) -> None:
    """Keep a started container's hosts current; ``mapped`` is what ``add_to`` gave it."""
    with _lock:
        _containers[container.id] = (container, address)
        names = hostnames()
        if mapped is not None and not set(names) - set(mapped):
            return
        try:
            _write_missing(container, address, names)
        except Exception as exc:
            logger.debug("Container %s: emulated hostnames not updated: %s", container.id, exc)


def refresh() -> None:
    """Add the hostname of an API or Function URL just created to every running container."""
    with _lock:
        if not _containers:
            return
        names = hostnames()
        for cid, (container, address) in list(_containers.items()):
            try:
                _write_missing(container, address, names)
            except Exception as exc:
                if "No such container" in str(exc) or "is not running" in str(exc):
                    _containers.pop(cid, None)
                else:
                    logger.debug("Container %s: emulated hostnames not updated: %s", cid, exc)
