# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
# Copies or substantial portions, including AI-assisted ports or rewrites, must retain this notice (see LICENSE).
"""Outbound requests to AWS-owned hostnames.

MiniStack never opens a socket to a real AWS host. A request it would send to
one (an API Gateway HTTP proxy integration, a CloudFront origin) goes to its
own gateway when the host is one this MiniStack answers, which routes it by
the Host header as AWS would; any other AWS-owned host is refused.
"""

import ssl
from urllib.parse import urlsplit, urlunsplit

AWS_OWNED_HOST_SUFFIXES = (".amazonaws.com", ".amazonaws.com.cn", ".on.aws", ".api.aws", ".cloudfront.net")


class AwsHostRefused(Exception):
    """An AWS-owned host this MiniStack does not answer."""


def normalize_host(host: str) -> str:
    h = (host or "").strip().lower()
    return h[:-1] if h.endswith(".") else h


def is_aws_owned_host(host: str) -> bool:
    return any(host == suffix.removeprefix(".") or host.endswith(suffix) for suffix in AWS_OWNED_HOST_SUFFIXES)


def is_served_here(host: str) -> bool:
    """Whether the gateway answers requests addressed to ``host`` (a lower-case name, no port)."""
    from ministack import app
    from ministack.core.router import service_for_host

    return (
        service_for_host(host) is not None
        or app._parse_lambda_url(host, "/") is not None
        or app._parse_cloudfront_dataplane_host(host) is not None
        or app._parse_lambda_web(host, "/") is not None
        or app._is_potential_alb_request(host, "/")
    )


def gateway_request_target(url: str) -> "tuple[str, str | None]":
    """``(url to dial, Host header)`` for a request to ``url``.

    A host AWS does not own is dialed as given (Host None). One this MiniStack
    answers becomes a request to its own gateway carrying the original Host;
    any other AWS-owned host raises AwsHostRefused.
    """
    parts = urlsplit(url)
    host = normalize_host(parts.hostname or "")
    if not is_aws_owned_host(host):
        return url, None
    if not is_served_here(host):
        raise AwsHostRefused(f"refusing to dial AWS-owned host {parts.hostname!r}")
    from ministack import app
    from ministack.core import tls

    scheme = "https" if tls.use_ssl_enabled() else "http"
    local = urlunsplit((scheme, f"localhost:{app._resolve_port()}", parts.path, parts.query, ""))
    return local, parts.netloc.rsplit("@", 1)[-1]


def gateway_ssl_context() -> ssl.SSLContext:
    """System roots plus the gateway's own certificate, for an HTTPS request to the gateway."""
    from ministack.core import tls

    ctx = ssl.create_default_context()
    ctx.load_verify_locations(tls.resolve_tls_material()[0])
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx
