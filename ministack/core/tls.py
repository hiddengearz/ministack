# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
# Copies or substantial portions, including AI-assisted ports or rewrites, must retain this notice (see LICENSE).
"""TLS material helpers — env-driven cert/key resolution for the gateway.

`USE_SSL=1` enables HTTPS (LocalStack-compatible). Self-signed cert
generation shells out to the `openssl` CLI present in both base images
(alpine adds it via `apk add openssl`; debian/slim already ships it). Only the
Java truststore needs a Python crypto dep, and degrades to None without one.
"""

import os
import subprocess
import sys
import tempfile


def _write_atomic(path: str, data: bytes) -> "str | None":
    """Write `data` to `path` via an atomic rename, world-readable (only public certificates are
    written here, and a container's non-root user must read them); None on failure."""
    try:
        handle, staging = tempfile.mkstemp(dir=os.path.dirname(path))
        with os.fdopen(handle, "wb") as out:
            out.write(data)
        os.chmod(staging, 0o644)  # Public certificates: other users' containers mount and trust them.
        os.replace(staging, path)
    except OSError:
        return None
    return path


def use_ssl_enabled() -> bool:
    return os.environ.get("USE_SSL", "").strip().lower() in ("1", "true", "yes")


def cognito_idp_host() -> str:
    """The host a Cognito token's `iss` names, which clients fetch keys from."""
    region = os.environ.get("MINISTACK_REGION", "us-east-1")
    return f"cognito-idp.{region}.amazonaws.com"


def certificate_regions():
    from ministack.core import vpc_network
    from ministack.services.account import _REGIONS_LIST

    regions = _REGIONS_LIST
    if vpc_network.enabled():
        import re
        regions = os.environ.get("MINISTACK_VPC_TLS_REGIONS", "").replace(",", " ").split()
        if any(not re.fullmatch("[a-z0-9-]{1,63}", r) for r in regions):
            raise RuntimeError("Invalid region in MINISTACK_VPC_TLS_REGIONS")
    return list(dict.fromkeys([os.environ.get("MINISTACK_REGION", "us-east-1"), *regions]))


def cognito_idp_hosts() -> "list[str]":
    """Cognito issuer hosts covered by the gateway certificate."""
    return [f"cognito-idp.{r}.amazonaws.com" for r in certificate_regions()]


def iot_endpoint_hosts() -> "list[str]":
    """Configured regions' IoT DescribeEndpoint hosts, which SDKs dial as https://<address>."""
    import ipaddress

    host = os.environ.get("MINISTACK_HOST", "localhost").strip().lower()
    try:
        ipaddress.ip_address(host)
        return []  # An address under an IP literal is not a DNS name a cert can carry.
    except ValueError:
        pass
    if not host or ":" in host:
        return []
    regions = certificate_regions()
    hosts = [name for r in regions for name in (f"*.iot.{r}.{host}", f"*.credentials.iot.{r}.{host}")]
    return list(dict.fromkeys(hosts))


def emulated_endpoint_hosts() -> "list[str]":
    """Configured regions' API Gateway invoke and Function URL hosts, which containers MiniStack starts resolve to it."""

    regions = certificate_regions()
    hosts = [name for r in regions for name in (f"*.execute-api.{r}.amazonaws.com", f"*.lambda-url.{r}.on.aws")]
    return list(dict.fromkeys(hosts))


def _advertised_host() -> str:
    """MINISTACK_HOST without a port, lower-cased; empty when unset."""
    host = os.environ.get("MINISTACK_HOST", "").strip().lower()
    if host.startswith("["):
        return host[1:host.find("]")] if "]" in host else ""
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def advertised_hosts() -> "list[str]":
    """The host MiniStack advertises for itself, and the S3 endpoint and bucket hosts a container
    gets under it and under host.docker.internal (``s3.<region>.<host>``, ``<bucket>.s3.<region>.<host>``)."""

    regions = certificate_regions()
    bases = ["host.docker.internal"]
    host = _advertised_host()
    if host and not _is_ip(host):
        bases.append(host)
    hosts = list(bases)
    for base in bases:
        for r in regions:
            hosts += [f"s3.{r}.{base}", f"*.s3.{r}.{base}"]
    return list(dict.fromkeys(hosts))


def _generated_cert_names() -> "list[str]":
    # Docker Lambda containers reach the gateway as host.docker.internal.
    from ministack.core import vpc_endpoints, vpc_network

    extra = vpc_endpoints.certificate_names(certificate_regions()) if vpc_network.enabled() else []
    names = list(dict.fromkeys(extra + advertised_hosts() + cognito_idp_hosts() + iot_endpoint_hosts()
                               + emulated_endpoint_hosts()))
    if extra and sum(len(n) + 3 for n in names) > 11000:
        raise RuntimeError("Too many TLS names. Reduce MINISTACK_VPC_TLS_REGIONS or supply a certificate.")
    return names


def _in_container() -> bool:
    return os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv")


_own_addresses_cache: "list[str] | None" = None


def _own_addresses() -> "list[str]":
    """MiniStack's own IPv4 addresses when it runs in a container: ECS and AgentCore containers on its
    network get AWS_ENDPOINT_URL with its address there.

    Read once: the gateway loads its certificate at start, so an address gained later (a network connected to
    MiniStack's container) must not change the names the certificate file needs, or it would be regenerated and
    stop being the certificate the gateway serves."""
    global _own_addresses_cache
    import socket

    if not _in_container():
        return []
    if _own_addresses_cache is None:
        try:
            infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        except OSError:
            return []
        _own_addresses_cache = [a for a in dict.fromkeys(info[4][0] for info in infos) if not a.startswith("127.")]
    return list(_own_addresses_cache)


def _generated_cert_ips() -> "list[str]":
    host = _advertised_host()
    ips = [host] if host and _is_ip(host) else []
    return [ip for ip in dict.fromkeys(ips + _own_addresses()) if ip not in ("127.0.0.1", "::1")]


def _certificates_pem(path: str) -> "bytes | None":
    """Only the CERTIFICATE blocks of the PEM file at ``path``, re-encoded; None if it has none.

    A user's MINISTACK_SSL_CERT may carry its private key too, and what is derived from it is handed to
    containers world-readable, so nothing but certificates is ever copied out of it.
    """
    try:
        data = open(path, "rb").read()
    except OSError:
        return None
    try:
        import warnings

        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding

        with warnings.catch_warnings():
            # Non-positive serials in the shipped roots: warns now, raises later.
            warnings.simplefilter("ignore")
            certs = x509.load_pem_x509_certificates(data)
        return b"".join(cert.public_bytes(Encoding.PEM) for cert in certs)
    except ImportError:
        pass
    except ValueError:
        return None
    import re
    import ssl

    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----\r?\n.+?-----END CERTIFICATE-----", data, re.S)
    try:
        pems = [ssl.DER_cert_to_PEM_cert(ssl.PEM_cert_to_DER_cert(block.decode("ascii"))) for block in blocks]
    except (ValueError, UnicodeDecodeError):
        return None
    return "".join(pems).encode() or None


def _derived_path(name: str) -> "str | None":
    """Where a file derived from the gateway certificate goes: MiniStack's own TLS directory, never
    beside a user-supplied certificate."""
    try:
        return os.path.join(private_tls_dir(), name)
    except SystemExit:
        return None


def public_cert_path(cert_path: str) -> "str | None":
    """A world-readable copy of the gateway certificate's certificates to hand containers, or None."""
    blob, target = _certificates_pem(cert_path), _derived_path("ministack-ca.pem")
    return _write_atomic(target, blob) if blob and target else None


def ca_bundle_path(cert_path: str) -> "str | None":
    """System roots plus `cert_path`'s certificates (the *_CA_BUNDLE vars replace the store), or None."""
    import ssl

    paths = ssl.get_default_verify_paths()
    system = paths.cafile or paths.openssl_cafile
    if not system or not os.path.exists(system):
        return None
    roots, ours, target = _certificates_pem(system), _certificates_pem(cert_path), _derived_path("ca-bundle.pem")
    if not (roots and ours and target):
        return None
    return _write_atomic(target, roots + ours)


JAVA_TRUSTSTORE_PASSWORD = "changeit"


def java_truststore_path(cert_path: str) -> "str | None":
    """The same trust as a PKCS12 truststore for the JVM, or None."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import (
            BestAvailableEncryption,
            pkcs12,
        )
    except ImportError:
        return None
    import ssl
    import warnings

    paths = ssl.get_default_verify_paths()
    system = paths.cafile or paths.openssl_cafile
    if not system or not os.path.exists(system):
        return None
    try:
        with warnings.catch_warnings():
            # Non-positive serials in the shipped roots: warns now, raises later.
            warnings.simplefilter("ignore")
            roots = x509.load_pem_x509_certificates(open(system, "rb").read())
            ours = _certificates_pem(cert_path)
            if not ours:
                return None
            roots.extend(x509.load_pem_x509_certificates(ours))
            blob = pkcs12.serialize_key_and_certificates(
                name=b"ministack", key=None, cert=None, cas=roots,
                encryption_algorithm=BestAvailableEncryption(
                    JAVA_TRUSTSTORE_PASSWORD.encode()),
            )
    except Exception:
        return None
    target = _derived_path("truststore.p12")
    return _write_atomic(target, blob) if target else None


def _cert_names(cert_path: str, names: "list[str]", ips: "list[str]" = (), *, exact=False) -> bool:
    """Whether the certificate at `cert_path` carries every name in `names` (and address in `ips`) as a SAN
    and is no CA.

    webpki (rustls) refuses a CA certificate served as the leaf (CaUsedAsEndEntity).
    """
    try:
        out = subprocess.run(
            ["openssl", "x509", "-in", cert_path, "-noout", "-ext", "subjectAltName,basicConstraints"],
            capture_output=True, text=True, check=False,
        )
    except OSError:
        return True  # No openssl to check with; leave the cached cert alone.
    text = out.stdout or ""
    import ipaddress

    listed = {item.strip() for item in text.replace("\n", ",").split(",")}
    if exact and {n[4:] for n in listed if n.startswith("DNS:")} != {"localhost", "ministack", *names}:
        return False
    return (all(f"DNS:{name}" in listed for name in names)
            and all(f"IP Address:{ipaddress.ip_address(ip).compressed}" in listed
                    or f"IP Address:{ipaddress.ip_address(ip).exploded}" in listed for ip in ips)
            and "CA:TRUE" not in text)


def trust_gateway_cert(env: dict) -> None:
    """Have a host process trust the gateway's certificate, unless env already names a CA."""
    try:
        cert_path, _key_path = resolve_tls_material()
    except SystemExit:
        return
    if not os.path.exists(cert_path):
        return
    env.setdefault("NODE_EXTRA_CA_CERTS", cert_path)
    bundle = ca_bundle_path(cert_path)
    if bundle:
        for var in ("AWS_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"):
            env.setdefault(var, bundle)


def _uid(info) -> int:
    return os.getuid() if hasattr(os, "getuid") else info.st_uid


def private_tls_dir() -> str:
    """``${TMPDIR}/ministack-tls``, created 0700. It holds the gateway's private key, so a directory
    another user owns is refused, and one left group- or world-accessible is recreated empty: anything
    in it may have been planted."""
    import shutil

    tls_dir = os.path.join(tempfile.gettempdir(), "ministack-tls")
    os.makedirs(tls_dir, mode=0o700, exist_ok=True)
    info = os.lstat(tls_dir)
    if os.path.islink(tls_dir) or not os.path.isdir(tls_dir) or info.st_uid != _uid(info):
        print(f"ERROR: {tls_dir} is not a directory owned by this user; remove it or set "
              "MINISTACK_SSL_CERT and MINISTACK_SSL_KEY.", file=sys.stderr)
        raise SystemExit(1)
    if info.st_mode & 0o077:
        shutil.rmtree(tls_dir)
        os.makedirs(tls_dir, mode=0o700)
        os.chmod(tls_dir, 0o700)
    return tls_dir


def _owned_file(path: str, *modes: int) -> bool:
    """A regular file (not a symlink) owned by this user with an allowed mode."""
    import stat

    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_uid == _uid(info) and stat.S_IMODE(info.st_mode) in modes


def resolve_tls_material() -> "tuple[str, str]":
    """Return (certfile, keyfile) PEM paths.

    BYO via `MINISTACK_SSL_CERT` + `MINISTACK_SSL_KEY` (e.g. `mkcert`),
    otherwise auto-generate a self-signed cert under `${TMPDIR}/ministack-tls/`
    and cache it across restarts.
    """
    cert = os.environ.get("MINISTACK_SSL_CERT", "").strip()
    key = os.environ.get("MINISTACK_SSL_KEY", "").strip()
    if cert or key:
        if not cert or not key:
            print("ERROR: MINISTACK_SSL_CERT and MINISTACK_SSL_KEY must be set together.",
                  file=sys.stderr)
            raise SystemExit(1)
        for label, path in (("MINISTACK_SSL_CERT", cert), ("MINISTACK_SSL_KEY", key)):
            if not os.path.exists(path):
                print(f"ERROR: {label} path not found: {path}", file=sys.stderr)
                raise SystemExit(1)
        return cert, key

    tls_dir = private_tls_dir()
    from ministack.core import vpc_network

    cert_path = os.path.join(tls_dir, "server.crt")
    key_path = os.path.join(tls_dir, "server.key")
    if not (_owned_file(cert_path, 0o600, 0o644) and _owned_file(key_path, 0o600)
            and _cert_names(cert_path, _generated_cert_names(), _generated_cert_ips(), exact=vpc_network.enabled())):
        # Reject symlinks, foreign owners and unsafe modes. A certificate cached by
        # an older build or for another MINISTACK_HOST lacks names. Regenerate both.
        for path in (cert_path, key_path):
            if os.path.lexists(path):
                os.remove(path)
    if not (os.path.exists(cert_path) and os.path.exists(key_path)):
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key_path, "-out", cert_path,
            "-days", "825",
            "-subj", "/CN=ministack-local/O=MiniStack",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
            "-addext", "extendedKeyUsage=serverAuth",
            "-addext",
            "subjectAltName="
            + "".join(f"DNS:{host}," for host in dict.fromkeys(["localhost", "ministack"] + _generated_cert_names()))
            + "".join(f"IP:{ip}," for ip in _generated_cert_ips())
            + "IP:127.0.0.1,IP:0:0:0:0:0:0:0:1",
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(key_path, 0o600)
    try:
        os.chmod(cert_path, 0o644)  # The certificate is public, so a cached 0600 one is opened up too.
    except OSError:
        pass
    return cert_path, key_path
