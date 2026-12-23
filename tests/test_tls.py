"""TLS / HTTPS support for the gateway listener (USE_SSL=1).

Each test spawns its own hypercorn process on a free port (the same way
the Docker ENTRYPOINT does) so the suite-wide fixture (port 4566, plain
HTTP) is unaffected.
"""

import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HYPERCORN_CONF = "file:ministack/core/hypercorn_conf.py"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _ctx_no_verify() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _wait_health(url: str, *, ctx: "ssl.SSLContext | None" = None, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, context=ctx, timeout=2)
            return
        except Exception as e:
            last = e
            time.sleep(0.3)
    raise AssertionError(f"{url} did not come up within {timeout}s: {last!r}")


def _byo_cert(tmp_path):
    """Generate a short-lived BYO cert via the openssl CLI for the BYO-path tests."""
    cert_path = tmp_path / "test.crt"
    key_path = tmp_path / "test.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key_path), "-out", str(cert_path),
        "-days", "1", "-subj", "/CN=test",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return str(cert_path), str(key_path)


def _spawn(env_extra: dict, port: int) -> subprocess.Popen:
    env = {**os.environ, "LOG_LEVEL": "WARNING", **env_extra}
    return subprocess.Popen(
        [sys.executable, "-m", "hypercorn", "ministack.app:app",
         "-c", HYPERCORN_CONF,
         "--bind", f"127.0.0.1:{port}",
         "--log-level", "warning",
         "--keep-alive", "75"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
        cwd=REPO_ROOT,
    )


def _terminate(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


@pytest.mark.serial
def test_tls_use_ssl_with_byo_cert(tmp_path):
    cert, key = _byo_cert(tmp_path)
    port = _free_port()
    proc = _spawn(
        {"USE_SSL": "1", "MINISTACK_SSL_CERT": cert, "MINISTACK_SSL_KEY": key},
        port,
    )
    try:
        _wait_health(f"https://127.0.0.1:{port}/_ministack/health", ctx=_ctx_no_verify())
    finally:
        _terminate(proc)


@pytest.mark.serial
def test_tls_use_ssl_auto_generated_cert():
    port = _free_port()
    proc = _spawn({"USE_SSL": "1"}, port)
    try:
        _wait_health(f"https://127.0.0.1:{port}/_ministack/health", ctx=_ctx_no_verify())
    finally:
        _terminate(proc)


@pytest.mark.serial
def test_tls_use_ssl_accepts_true_value(tmp_path):
    cert, key = _byo_cert(tmp_path)
    port = _free_port()
    proc = _spawn(
        {"USE_SSL": "true", "MINISTACK_SSL_CERT": cert, "MINISTACK_SSL_KEY": key},
        port,
    )
    try:
        _wait_health(f"https://127.0.0.1:{port}/_ministack/health", ctx=_ctx_no_verify())
    finally:
        _terminate(proc)


@pytest.mark.serial
def test_tls_disabled_by_default_serves_http():
    """Without USE_SSL the gateway speaks plain HTTP (existing behaviour)."""
    port = _free_port()
    proc = _spawn({}, port)
    try:
        _wait_health(f"http://127.0.0.1:{port}/_ministack/health")
    finally:
        _terminate(proc)


@pytest.mark.serial
def test_tls_partial_cert_config_rejected():
    """Setting only one of MINISTACK_SSL_CERT / KEY must error out fast."""
    port = _free_port()
    proc = _spawn({"USE_SSL": "1", "MINISTACK_SSL_CERT": "/nonexistent.crt"}, port)
    try:
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        _terminate(proc)
        pytest.fail("hypercorn should have exited when SSL cert/key were partially configured")
    assert rc != 0


# ---------------------------------------------------------------------------
# The Cognito issuer host: a token's `iss` names
# cognito-idp.{region}.amazonaws.com, so the gateway certificate has to as
# well for a client that follows it to complete a handshake.
# ---------------------------------------------------------------------------


def _san_of(cert_path):
    out = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-ext", "subjectAltName"],
        capture_output=True, text=True, check=True)
    return out.stdout


def test_generated_cert_names_the_cognito_issuer_host(tmp_path, monkeypatch):
    from ministack.core import tls

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setenv("MINISTACK_REGION", "eu-west-2")
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)
    cert_path, _key = tls.resolve_tls_material()
    san = _san_of(cert_path)
    assert "DNS:cognito-idp.eu-west-2.amazonaws.com" in san
    assert "DNS:cognito-idp.ap-southeast-2.amazonaws.com" in san
    assert tls.cognito_idp_host() == "cognito-idp.eu-west-2.amazonaws.com"


def test_cached_cert_without_the_issuer_hosts_is_regenerated(tmp_path, monkeypatch):
    """A cert cached by an older build lacks the issuer hosts and is replaced."""
    from ministack.core import tls

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)
    tls_dir = tmp_path / "ministack-tls"
    tls_dir.mkdir()
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(tls_dir / "server.key"), "-out", str(tls_dir / "server.crt"),
        "-days", "1", "-subj", "/CN=old", "-addext", "subjectAltName=DNS:localhost",
    ], check=True, capture_output=True)
    cert, _ = tls.resolve_tls_material()
    assert "DNS:cognito-idp.us-east-1.amazonaws.com" in _san_of(cert)


def test_cached_cert_with_an_extra_name_is_kept(tmp_path, monkeypatch):
    """Clients may trust the cached certificate already. Only an isolated VPC, whose TLS limits its size, replaces it."""
    from ministack.core import tls

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    for name in ("MINISTACK_SSL_CERT", "MINISTACK_SSL_KEY", "MINISTACK_VPC_NETWORK"):
        monkeypatch.delenv(name, raising=False)
    generated = tls._generated_cert_names
    monkeypatch.setattr(tls, "_generated_cert_names", lambda: generated() + ["extra.example.com"])
    first = open(tls.resolve_tls_material()[0], "rb").read()
    monkeypatch.setattr(tls, "_generated_cert_names", generated)
    assert open(tls.resolve_tls_material()[0], "rb").read() == first
    monkeypatch.setenv("MINISTACK_VPC_NETWORK", "1")
    assert "extra.example.com" not in _san_of(tls.resolve_tls_material()[0])


def test_cached_cert_is_reused_across_regions(tmp_path, monkeypatch):
    from ministack.core import tls

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)
    monkeypatch.setenv("MINISTACK_REGION", "eu-west-2")
    first, _ = tls.resolve_tls_material()
    first_bytes = open(first, "rb").read()
    monkeypatch.setenv("MINISTACK_REGION", "us-east-1")
    second, _ = tls.resolve_tls_material()
    assert open(second, "rb").read() == first_bytes


# ---------------------------------------------------------------------------
# The IoT endpoint hosts: DescribeEndpoint answers a bare address that SDKs
# dial as https://<address>, as on AWS, so the gateway certificate has to
# name it for that handshake to verify.
# ---------------------------------------------------------------------------


def _checkhost(cert_path, host):
    out = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-checkhost", host],
        capture_output=True, text=True, check=False)
    return "does match" in out.stdout


def test_generated_cert_names_the_iot_endpoint_hosts(tmp_path, monkeypatch):
    from ministack.core import tls

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setenv("MINISTACK_HOST", "localhost.localstack.cloud")
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)
    cert_path, _key = tls.resolve_tls_material()
    assert _checkhost(cert_path, "f7b11509f4d675-ats.iot.eu-central-1.localhost.localstack.cloud")
    assert _checkhost(cert_path, "f7b11509f4d675.credentials.iot.ap-southeast-2.localhost.localstack.cloud")
    assert not _checkhost(cert_path, "f7b11509f4d675-ats.iot.eu-central-1.example.com")


def test_cached_cert_for_another_ministack_host_is_regenerated(tmp_path, monkeypatch):
    from ministack.core import tls

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)
    monkeypatch.setenv("MINISTACK_HOST", "first.test")
    tls.resolve_tls_material()
    monkeypatch.setenv("MINISTACK_HOST", "second.test")
    cert, _ = tls.resolve_tls_material()
    assert _checkhost(cert, "abc-ats.iot.us-east-1.second.test")
    assert "DNS:cognito-idp.us-east-1.amazonaws.com" in _san_of(cert)


def test_ip_ministack_host_adds_no_iot_names(monkeypatch):
    from ministack.core import tls

    monkeypatch.setenv("MINISTACK_HOST", "192.0.2.10")
    assert tls.iot_endpoint_hosts() == []


@pytest.mark.serial
def test_iot_data_client_reaches_the_described_endpoint_over_https(tmp_path, monkeypatch):
    """The AWS SDK pattern: endpoint_url=f"https://{endpointAddress}", verified."""
    import boto3

    port = _free_port()
    proc = _spawn({"USE_SSL": "1", "TMPDIR": str(tmp_path), "MINISTACK_HOST": "localhost",
                   "GATEWAY_PORT": str(port), "MINISTACK_SSL_CERT": "", "MINISTACK_SSL_KEY": ""}, port)
    try:
        _wait_health(f"https://127.0.0.1:{port}/_ministack/health", ctx=_ctx_no_verify())
        cert = str(tmp_path / "ministack-tls" / "server.crt")
        kw = {"region_name": "eu-central-1", "aws_access_key_id": "test",
              "aws_secret_access_key": "test", "verify": cert}
        address = boto3.client("iot", endpoint_url=f"https://localhost:{port}", **kw).describe_endpoint(
            endpointType="iot:Data-ATS")["endpointAddress"]
        host = address.rsplit(":", 1)[0]
        assert host.endswith("-ats.iot.eu-central-1.localhost")
        # *.localhost resolution varies by platform; the certificate check is what is under test.
        real_getaddrinfo = socket.getaddrinfo
        monkeypatch.setattr(socket, "getaddrinfo",
                            lambda h, *a, **k: real_getaddrinfo("127.0.0.1" if h == host else h, *a, **k))
        data = boto3.client("iot-data", endpoint_url=f"https://{address}", **kw)
        assert data.publish(topic="ats/check", payload=b"{}")["ResponseMetadata"]["HTTPStatusCode"] == 200
    finally:
        _terminate(proc)


_CFN_RESPONDER = """\
import json, urllib.request

def handler(event, context):
    body = json.dumps({"Status": "SUCCESS", "PhysicalResourceId": "tls", "StackId": event["StackId"],
                       "RequestId": event["RequestId"], "LogicalResourceId": event["LogicalResourceId"],
                       "Data": {"Scheme": event["ResponseURL"].split(":", 1)[0]}}).encode()
    urllib.request.urlopen(urllib.request.Request(event["ResponseURL"], data=body, method="PUT"), timeout=10)
"""


@pytest.mark.serial
def test_python_custom_resource_answers_its_response_url_over_https(tmp_path):
    """A Python handler PUTs its ResponseURL with urllib, as CDK's bucket notifications handler does."""
    import io
    import json
    import zipfile

    import boto3

    port = _free_port()
    proc = _spawn({"USE_SSL": "1", "TMPDIR": str(tmp_path), "MINISTACK_HOST": "localhost",
                   "GATEWAY_PORT": str(port), "MINISTACK_SSL_CERT": "", "MINISTACK_SSL_KEY": ""}, port)
    try:
        _wait_health(f"https://127.0.0.1:{port}/_ministack/health", ctx=_ctx_no_verify())
        kw = {"endpoint_url": f"https://localhost:{port}", "region_name": "us-east-1",
              "aws_access_key_id": "test", "aws_secret_access_key": "test",
              "verify": str(tmp_path / "ministack-tls" / "server.crt")}
        code = io.BytesIO()
        with zipfile.ZipFile(code, "w") as zf:
            zf.writestr("index.py", _CFN_RESPONDER)
        role = boto3.client("iam", **kw).create_role(RoleName="tls-responder", AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                    "Principal": {"Service": "lambda.amazonaws.com"}}]}))["Role"]["Arn"]
        arn = boto3.client("lambda", **kw).create_function(
            FunctionName="tls-responder", Runtime="python3.12", Role=role,
            Handler="index.handler", Code={"ZipFile": code.getvalue()})["FunctionArn"]
        cfn = boto3.client("cloudformation", **kw)
        cfn.create_stack(StackName="tls-cr", TemplateBody=json.dumps({
            "Resources": {"CR": {"Type": "Custom::Tls", "Properties": {"ServiceToken": arn, "ServiceTimeout": "20"}}},
            "Outputs": {"Scheme": {"Value": {"Fn::GetAtt": ["CR", "Scheme"]}}},
        }))
        deadline = time.time() + 60
        while (stack := cfn.describe_stacks(StackName="tls-cr")["Stacks"][0])["StackStatus"].endswith("_IN_PROGRESS"):
            assert time.time() < deadline, stack
            time.sleep(1)
        assert stack["StackStatus"] == "CREATE_COMPLETE", stack.get("StackStatusReason")
        assert stack["Outputs"][0]["OutputValue"] == "https"
    finally:
        _terminate(proc)


def test_byo_certificate_is_never_regenerated(tmp_path, monkeypatch):
    """MINISTACK_SSL_CERT is the operator's, so the issuer host is their
    business and we must hand it back untouched."""
    from ministack.core import tls

    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    cert.write_text("cert"), key.write_text("key")
    monkeypatch.setenv("MINISTACK_SSL_CERT", str(cert))
    monkeypatch.setenv("MINISTACK_SSL_KEY", str(key))
    assert tls.resolve_tls_material() == (str(cert), str(key))
    assert cert.read_text() == "cert"


def test_port_is_bindable_reports_a_taken_port():
    from ministack.app import _port_is_bindable

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        port = taken.getsockname()[1]
        assert _port_is_bindable("127.0.0.1", port) is False
    assert _port_is_bindable("127.0.0.1", _free_port()) is True


def test_ca_bundle_keeps_the_public_roots(tmp_path, monkeypatch):
    """AWS_CA_BUNDLE and REQUESTS_CA_BUNDLE replace the trust store, so the
    bundle we hand a container must still verify everything else it calls."""
    from ministack.core import tls

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)
    cert_path, _key = tls.resolve_tls_material()
    bundle = tls.ca_bundle_path(cert_path)
    assert bundle, "no system trust store to build a bundle from"
    ctx = ssl.create_default_context(cafile=bundle)
    assert len(ctx.get_ca_certs()) > 5
    assert open(cert_path).read() in open(bundle).read()


def test_java_truststore_carries_our_cert_and_the_public_roots(tmp_path, monkeypatch):
    """A JVM reads neither AWS_CA_BUNDLE nor a PEM bundle, so a Java handler
    gets a PKCS12 store, and it must not cost it the public roots either."""
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import pkcs12

    from ministack.core import tls

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)
    cert_path, _key = tls.resolve_tls_material()
    store = tls.java_truststore_path(cert_path)
    assert store and store.endswith(".p12")

    loaded = pkcs12.load_pkcs12(
        open(store, "rb").read(), tls.JAVA_TRUSTSTORE_PASSWORD.encode())
    ours = x509.load_pem_x509_certificate(open(cert_path, "rb").read())
    subjects = [entry.certificate.subject for entry in loaded.additional_certs]
    assert ours.subject in subjects
    assert len(subjects) > 5


def _fresh_tls(tmp_path, monkeypatch):
    import tempfile

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setenv("USE_SSL", "1")
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)


def test_generated_cert_and_bundles_are_readable_and_the_key_is_not(tmp_path, monkeypatch):
    """Other users' containers mount the TLS dir and trust the cert, so only the key stays private."""
    import stat

    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    cert_path, key_path = tls.resolve_tls_material()
    assert stat.S_IMODE(os.stat(cert_path).st_mode) == 0o644
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600
    bundle = tls.ca_bundle_path(cert_path)
    assert bundle and stat.S_IMODE(os.stat(bundle).st_mode) == 0o644

    original = open(cert_path, "rb").read()
    os.chmod(cert_path, 0o600)  # A cert cached by an older build.
    tls.resolve_tls_material()
    assert stat.S_IMODE(os.stat(cert_path).st_mode) == 0o644
    # Both the upgrade and subsequent container launches must retain the served certificate.
    tls.resolve_tls_material()
    assert open(cert_path, "rb").read() == original


def test_generated_cert_is_a_server_certificate_not_a_ca(tmp_path, monkeypatch):
    """webpki (rustls) refuses a CA certificate presented as the server's, CaUsedAsEndEntity."""
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    cert_path, _key = tls.resolve_tls_material()
    out = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-ext", "basicConstraints,extendedKeyUsage"],
        capture_output=True, text=True, check=True).stdout
    assert "CA:FALSE" in out and "CA:TRUE" not in out
    assert "TLS Web Server Authentication" in out
    verify = subprocess.run(["openssl", "verify", "-CAfile", cert_path, cert_path],
                            capture_output=True, text=True)
    assert verify.returncode == 0, verify.stdout + verify.stderr


def test_generated_cert_names_the_docker_gateway_host(tmp_path, monkeypatch):
    """Docker Lambdas dial https://host.docker.internal:<port>; a cert cached without that name is replaced."""
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    tls_dir = tmp_path / "ministack-tls"
    tls_dir.mkdir()
    names = "".join(f"DNS:{h}," for h in tls.cognito_idp_hosts() + tls.iot_endpoint_hosts())
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(tls_dir / "server.key"), "-out", str(tls_dir / "server.crt"),
        "-days", "1", "-subj", "/CN=old", "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", f"subjectAltName={names}DNS:localhost",
    ], check=True, capture_output=True)
    cert, _ = tls.resolve_tls_material()
    assert cert == str(tls_dir / "server.crt")
    assert _checkhost(cert, "host.docker.internal")


def test_cached_ca_certificate_is_regenerated(tmp_path, monkeypatch):
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    tls_dir = tmp_path / "ministack-tls"
    tls_dir.mkdir()
    names = "".join(f"DNS:{h}," for h in tls._generated_cert_names())
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(tls_dir / "server.key"), "-out", str(tls_dir / "server.crt"),
        "-days", "1", "-subj", "/CN=old", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", f"subjectAltName={names}DNS:localhost",
    ], check=True, capture_output=True)
    cert, _ = tls.resolve_tls_material()
    assert "CA:FALSE" in subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-ext", "basicConstraints"],
                                        capture_output=True, text=True, check=True).stdout


# ---------------------------------------------------------------------------
# API Gateway invoke hosts and Function URL hosts: containers MiniStack starts
# resolve them to the gateway, and dial them as https://<name>, so the gateway
# certificate has to name them.
# ---------------------------------------------------------------------------


def test_generated_cert_names_the_execute_api_and_function_url_hosts(tmp_path, monkeypatch):
    from ministack.core import tls

    # A fresh directory: setting TMPDIR alone reuses the cert cached in the process's temp dir.
    _fresh_tls(tmp_path, monkeypatch)
    cert_path, _key = tls.resolve_tls_material()
    assert _checkhost(cert_path, "a1b2c3d4e5.execute-api.us-east-1.amazonaws.com")
    assert _checkhost(cert_path, "a1b2c3d4e5.execute-api.eu-central-1.amazonaws.com")
    assert _checkhost(cert_path, "abcdefghijklmnopqrstuvwxyz012345.lambda-url.ap-southeast-2.on.aws")
    assert not _checkhost(cert_path, "a.b.execute-api.us-east-1.amazonaws.com")


# ---------------------------------------------------------------------------
# The advertised MINISTACK_HOST and the S3 endpoint and bucket hosts a
# container gets under it and under host.docker.internal. A wildcard covers
# one label only. The default certificate is the one users are told to trust
# host-wide, so it carries no blanket wildcard for real AWS names.
# ---------------------------------------------------------------------------


def test_generated_cert_names_s3_hosts_under_host_docker_internal(tmp_path, monkeypatch):
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    cert_path, _key = tls.resolve_tls_material()
    for host in ("s3.us-east-1.host.docker.internal", "my-bucket.s3.us-east-1.host.docker.internal",
                 "my-bucket.s3.eu-central-1.host.docker.internal"):
        assert _checkhost(cert_path, host), host
    assert not _checkhost(cert_path, "a.b.s3.us-east-1.host.docker.internal")


def test_generated_cert_names_the_advertised_ministack_host(tmp_path, monkeypatch):
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    monkeypatch.setenv("MINISTACK_HOST", "ministack-spike:4566")
    cert_path, _key = tls.resolve_tls_material()
    for host in ("ministack-spike", "s3.us-east-1.ministack-spike", "my-bucket.s3.eu-west-1.ministack-spike"):
        assert _checkhost(cert_path, host), host


def test_cached_cert_is_regenerated_when_ministack_host_changes(tmp_path, monkeypatch):
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    monkeypatch.setenv("MINISTACK_HOST", "first-name")
    tls.resolve_tls_material()
    monkeypatch.setenv("MINISTACK_HOST", "second-name")
    cert_path, _key = tls.resolve_tls_material()
    assert _checkhost(cert_path, "second-name")


def test_ip_ministack_host_is_named_as_an_ip_address(tmp_path, monkeypatch):
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    monkeypatch.setenv("MINISTACK_HOST", "192.0.2.10")
    cert_path, _key = tls.resolve_tls_material()
    assert "IP Address:192.0.2.10" in _san_of(cert_path)


def test_default_cert_has_no_blanket_aws_wildcards(tmp_path, monkeypatch):
    """Users trust this certificate host-wide; it must not verify for arbitrary AWS endpoints."""
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    cert_path, _key = tls.resolve_tls_material()
    san = _san_of(cert_path)
    for name in ("DNS:*.amazonaws.com", "DNS:*.us-east-1.amazonaws.com", "DNS:*.s3.us-east-1.amazonaws.com",
                 "DNS:*.us-east-1.api.aws", "DNS:*.s3.amazonaws.com"):
        assert name + "," not in san + ",", name
    for host in ("sts.us-east-1.amazonaws.com", "my-bucket.s3.us-east-1.amazonaws.com", "lambda.us-west-2.api.aws",
                 "sts.amazonaws.com"):
        assert not _checkhost(cert_path, host), host


def test_tls_directory_is_private_to_its_owner(tmp_path, monkeypatch):
    import stat

    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    cert_path, key_path = tls.resolve_tls_material()
    assert stat.S_IMODE(os.stat(os.path.dirname(cert_path)).st_mode) == 0o700
    assert os.stat(os.path.dirname(cert_path)).st_uid == os.getuid()
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600


def test_tls_directory_left_open_is_recreated_fresh(tmp_path, monkeypatch):
    """Group- or world-accessible: anything inside may have been planted, so none of it is reused."""
    import stat

    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    tls_dir = tmp_path / "ministack-tls"
    tls_dir.mkdir()
    os.chmod(tls_dir, 0o777)
    (tls_dir / "planted").write_text("x")
    cert_path, _key = tls.resolve_tls_material()
    assert stat.S_IMODE(os.stat(tls_dir).st_mode) == 0o700
    assert not (tls_dir / "planted").exists()
    assert os.path.exists(cert_path)


def test_symlinked_certificate_is_not_used(tmp_path, monkeypatch):
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    cert_path, key_path = tls.resolve_tls_material()
    elsewhere = tmp_path / "elsewhere.crt"
    elsewhere.write_bytes(open(cert_path, "rb").read())
    os.remove(cert_path)
    os.symlink(elsewhere, cert_path)
    assert tls.resolve_tls_material() == (cert_path, key_path)
    assert not os.path.islink(cert_path)
    assert elsewhere.exists()


@pytest.mark.parametrize("unsafe_key", [False, True])
def test_unsafe_tls_mode_regenerates_the_pair(tmp_path, monkeypatch, unsafe_key):
    import stat

    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    cert_path, key_path = tls.resolve_tls_material()
    old_key = open(key_path, "rb").read()
    if unsafe_key:
        os.chmod(key_path, 0o644)
    else:
        os.chmod(cert_path, 0o664)
    tls.resolve_tls_material()
    assert open(key_path, "rb").read() != old_key
    assert stat.S_IMODE(os.lstat(cert_path).st_mode) == 0o644
    assert stat.S_IMODE(os.lstat(key_path).st_mode) == 0o600


def test_key_owned_by_another_user_is_regenerated(tmp_path, monkeypatch):
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    cert_path, key_path = tls.resolve_tls_material()
    old_key = open(key_path, "rb").read()
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if str(path) == key_path:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid + 1,
                                   st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
        return st

    monkeypatch.setattr(tls.os, "lstat", lstat)
    tls.resolve_tls_material()
    monkeypatch.setattr(tls.os, "lstat", real_lstat)
    assert open(key_path, "rb").read() != old_key


def test_tls_directory_owned_by_another_user_is_refused(tmp_path, monkeypatch):
    """A shared temp directory another user created first could hold a key that user knows."""
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    (tmp_path / "ministack-tls").mkdir()
    monkeypatch.setattr(tls.os, "getuid", lambda: os.stat(tmp_path).st_uid + 1)
    with pytest.raises(SystemExit):
        tls.resolve_tls_material()


def test_public_trust_files_are_world_readable_and_the_key_is_private(tmp_path, monkeypatch):
    """A container that runs as a non-root user must be able to read the trust files it is
    handed; the gateway's private key stays private to MiniStack."""
    import stat
    import tempfile

    from ministack.core import tls

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)
    cert_path, key_path = tls.resolve_tls_material()
    public = tls.public_cert_path(cert_path)
    assert public and public != cert_path
    assert open(public).read() == open(cert_path).read()
    for path in (public, tls.ca_bundle_path(cert_path), tls.java_truststore_path(cert_path)):
        if path:
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o644, path
    assert stat.S_IMODE(os.stat(cert_path).st_mode) == 0o644
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600



def _combined_pem(tmp_path):
    """A user-supplied MINISTACK_SSL_CERT that carries its private key too, as some tools write it."""
    cert, key = _byo_cert(tmp_path)
    combined = tmp_path / "byo" / "combined.pem"
    combined.parent.mkdir()
    combined.write_bytes(open(cert, "rb").read() + open(key, "rb").read())
    return str(combined), open(cert).read()


def test_files_derived_from_a_combined_pem_carry_only_its_certificate(tmp_path, monkeypatch):
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    combined, cert_text = _combined_pem(tmp_path)
    paths = [tls.public_cert_path(combined), tls.ca_bundle_path(combined), tls.java_truststore_path(combined)]
    for path in paths[:2]:
        assert path, "nothing written"
        text = open(path).read()
        assert "PRIVATE KEY" not in text, path
        assert cert_text.strip() in text, path
    for path in paths:
        if path:
            assert os.path.dirname(path) == tls.private_tls_dir(), path
    assert sorted(os.listdir(tmp_path / "byo")) == ["combined.pem"]


def test_nothing_is_derived_from_a_pem_without_a_certificate(tmp_path, monkeypatch):
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    _cert, key = _byo_cert(tmp_path)
    assert tls.public_cert_path(key) is None
    assert tls.ca_bundle_path(key) is None
    assert tls.java_truststore_path(key) is None


def test_certificates_are_extracted_without_cryptography_too(tmp_path, monkeypatch):
    """cryptography is an optional dependency; the stdlib path must also drop the key."""
    import sys

    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    combined, cert_text = _combined_pem(tmp_path)
    monkeypatch.setitem(sys.modules, "cryptography", None)
    path = tls.public_cert_path(combined)
    text = open(path).read()
    assert "PRIVATE KEY" not in text and cert_text.strip() in text


def test_generated_cert_names_ministacks_own_container_addresses(tmp_path, monkeypatch):
    """ECS and AgentCore containers on MiniStack's network get AWS_ENDPOINT_URL with its address there."""
    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    monkeypatch.setattr(tls, "_own_addresses", lambda: ["172.18.0.5"])
    cert_path, _key = tls.resolve_tls_material()
    assert "IP Address:172.18.0.5" in _san_of(cert_path)


def test_own_addresses_are_read_once_so_a_network_attached_later_keeps_the_served_cert(tmp_path, monkeypatch):
    """The gateway loads its certificate once, at start. An address MiniStack gains later (a network connected to
    its container, such as a VPC code interpreter session's) must not change the names on the file, or the file
    containers are given to trust stops being the certificate the gateway serves."""
    import socket

    from ministack.core import tls

    _fresh_tls(tmp_path, monkeypatch)
    monkeypatch.setattr(tls, "_in_container", lambda: True)
    monkeypatch.setattr(tls, "_own_addresses_cache", None)
    addresses = [["172.18.0.5"]]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in addresses[0]])
    cert_path, _key = tls.resolve_tls_material()
    served = open(cert_path, "rb").read()
    addresses[0] = ["172.18.0.5", "172.21.0.2"]
    assert tls._own_addresses() == ["172.18.0.5"]
    assert tls.resolve_tls_material()[0] == cert_path
    assert open(cert_path, "rb").read() == served


def test_own_addresses_are_none_outside_a_container(monkeypatch):
    from ministack.core import tls

    monkeypatch.setattr(tls, "_in_container", lambda: False)
    assert tls._own_addresses() == []
