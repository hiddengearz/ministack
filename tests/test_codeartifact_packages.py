"""Local registry responses and real endpoint dispatch. No AWS or public network."""
import asyncio
import base64
import hashlib
import io
import json
import os
import tarfile
import threading
import time
import uuid
import zipfile
from urllib.parse import unquote, urlsplit

import pytest

from ministack.core.responses import get_account_id, request_scope
from ministack.core.vpc_gateway import dispatch
from ministack.services import codeartifact as ca

JSON = "application/vnd.pypi.simple.v1+json"
INSTALL = "application/vnd.npm.install-v1+json"


@pytest.fixture(scope="session")
def reset_server():
    pass


def token(domain="demo"):
    reply = ca._get_authorization_token(get_account_id(), {"domain": domain}.get)
    return json.loads(reply[2])["authorizationToken"]


def host():
    return f"demo-{get_account_id()}.d.codeartifact.us-east-1.amazonaws.com"


class Registry:
    def __init__(self, monkeypatch, tmp_path):
        from ministack.services import codeartifact_packages as packages
        self.calls = []
        self.routes = {}
        self.closed = []
        self.peak = 0
        self.stall = None
        monkeypatch.setattr(packages, "_connect", self.connect)
        monkeypatch.setattr(packages, "_directory", lambda: tmp_path)
        self.directory = tmp_path

    def npm(self, name, dependency=None, content=b"module.exports = 42"):
        manifest = dict(name=name, version="1.0.0", description="example")
        if dependency:
            manifest["dependencies"] = {dependency: "1.0.0"}
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as archive:
            for path, data in [("package.json", json.dumps(manifest).encode()), ("index.js", content)]:
                entry = tarfile.TarInfo("package/" + path)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
        blob = out.getvalue()
        path = f"/{name}/-/{name.split('/')[-1]}-1.0.0.tgz"
        self.routes[path] = blob
        manifest["dist"] = dict(tarball="https://registry.npmjs.org" + path,
                                integrity="sha512-" + base64.b64encode(hashlib.sha512(blob).digest()).decode(),
                                shasum=hashlib.sha1(blob).hexdigest())
        self.routes["/" + name] = {"name": name, "dist-tags": {"latest": "1.0.0"},
                                   "versions": {"1.0.0": manifest}, "readme": "example"}
        return path

    def pypi(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("demo_pkg.py", "value = 42")
            prefix = "demo_pkg-1.0.dist-info/"
            z.writestr(prefix + "WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
            z.writestr(prefix + "METADATA", "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.0\n")
            z.writestr(prefix + "RECORD", "")
        file = "demo_pkg-1.0-py3-none-any.whl"
        self.routes["/packages/" + file] = out.getvalue()
        asset = {"filename": file, "url": "https://files.pythonhosted.org/packages/" + file,
                 "hashes": {"sha256": hashlib.sha256(out.getvalue()).hexdigest()},
                 "requires-python": ">=3.8", "yanked": False, "core-metadata": True}
        self.routes["/simple/demo-pkg/"] = {"name": "demo-pkg", "files": [asset]}
        return asset

    async def connect(self, host):
        registry = self
        reader = asyncio.StreamReader()

        class Writer:
            def write(self, data):
                if not data:
                    return
                assert b"authorization" not in data.lower() and b"cookie:" not in data.lower()
                self.path = path = unquote(data.split()[1].decode())
                assert "?" not in path
                registry.calls.append((host, path))
                registry.peak = max(registry.peak, len(registry.calls) - len(registry.closed))
                value = registry.routes.get(path)
                if isinstance(value, Exception):
                    raise value
                if value is None:
                    reader.feed_data(b"HTTP/1.1 404 Missing\r\nContent-Length: 0\r\n\r\n")
                elif isinstance(value, str):
                    reader.feed_data(f"HTTP/1.1 302 Found\r\nLocation: {value}\r\n\r\n".encode())
                else:
                    data = value if isinstance(value, bytes) else json.dumps(value).encode()
                    reader.feed_data(f"HTTP/1.1 200 OK\r\nContent-Length: {len(data)}\r\n\r\n".encode())
                    if path == registry.stall:
                        reader.feed_data(data[:1])
                        return
                    reader.feed_data(data)
                reader.feed_eof()

            async def drain(self):
                await asyncio.sleep(.01)

            def close(self):
                registry.closed.append(getattr(self, "path", None))

        return reader, Writer()


def repositories():
    ca.create_domain("demo")
    ca.create_repository("demo", "npmjs", external_connections=["public:npmjs"])
    ca.create_repository("demo", "python", external_connections=["public:pypi"])
    ca.create_repository("demo", "middle", upstreams=["npmjs"])
    ca.create_repository("demo", "tools", upstreams=["middle", "python"])


@pytest.fixture
def registry(monkeypatch, tmp_path):
    with request_scope(str(uuid.uuid4().int)[:12], "us-east-1"):
        repositories()
        yield Registry(monkeypatch, tmp_path)


async def read(path, accept="*/*", auth=None, policy=None, method="GET", disconnect=None):
    ep = dict(VpcId="vpc", VpcEndpointId="vpce", ServiceName="com.amazonaws.us-east-1.codeartifact.repositories",
              PolicyDocument=policy)
    headers = {"host": host(), "accept": accept, "cookie": "private",
               "authorization": "Bearer " + token() if auth is None else auth}
    scope = dict(type="http", method=method, path=unquote(path), raw_path=path.encode(), query_string=b"key=secret",
                 headers=[(k.encode(), v.encode()) for k, v in headers.items()])
    messages = []

    incoming = [{"type": "http.request", "body": b""}]

    async def receive():
        if incoming:
            return incoming.pop()
        if disconnect:
            await disconnect()
        else:
            await asyncio.Future()
        return {"type": "http.disconnect"}

    async def send(message):
        messages.append(message)

    await dispatch(scope, receive, send, lambda: True, {}, {"PrivateIpAddress": "10.0.0.7"}, ep, host())
    if messages:
        return messages[0]["status"], b"".join(m.get("body", b"") for m in messages)


def get(*args, **kwargs):
    return asyncio.run(read(*args, **kwargs))


def test_npm_and_retention(registry):
    asset = registry.npm("@scope/demo")
    ca.update_repository("demo", "middle", upstreams=["tools", "npmjs"])
    path = "/npm/tools/"
    assert get(path + "-/ping")[0] == 200
    for name, accept in [("@scope%2fdemo", INSTALL), ("@scope/demo", "application/json")]:
        status, data = get(path + name, accept)
        assert status == 200
        meta = json.loads(data)
        assert ("readme" in meta) == (accept != INSTALL)
        dist = meta["versions"]["1.0.0"]["dist"]
        assert dist["tarball"] == "https://" + host() + path.rstrip("/") + asset
        assert dist["integrity"] and dist["shasum"]
    policy = {"Statement": [{"Effect": "Allow", "Action": "codeartifact:ReadFromRepository",
                             "Resource": ca._repository_arn("demo", "tools"), "Principal": "*"}]}
    assert get("/npm/tools" + asset, policy=policy) == (200, registry.routes[asset])
    ca.update_repository("demo", "middle", upstreams=[])
    ca.disassociate_external_connection("demo", "npmjs", "public:npmjs")
    registry.calls.clear()
    assert get("/npm/middle" + asset)[0] == 404
    assert get("/npm/npmjs" + asset)[0] == 200
    ca.delete_repository("demo", "npmjs")
    assert get("/npm/tools" + asset, method="HEAD") == (200, b"")
    assert get("/npm/tools" + asset) == (200, registry.routes[asset])
    assert get(path + "@scope/demo")[0] == 200
    assert not registry.calls


def test_order_and_isolation(registry):
    asset = registry.npm("demo")
    original = registry.routes[asset]
    assert get("/npm/npmjs" + asset) == (200, original)
    ca.create_repository("demo", "second", external_connections=["public:npmjs"])
    registry.npm("demo", content=b"different")
    assert get("/npm/second" + asset) == (200, registry.routes[asset])
    ca.update_repository("demo", "tools", upstreams=["middle", "second"])
    assert get("/npm/tools" + asset) == (200, original)
    ca.update_repository("demo", "tools", upstreams=["second"])
    assert get("/npm/tools" + asset) == (200, original)
    with request_scope("999999999999", "us-east-1"):
        repositories()
        ca.update_repository("demo", "tools", upstreams=[])
        assert get("/npm/tools" + asset)[0] == 404
        registry.routes["/demo"] = OSError()
        assert get("/npm/npmjs" + asset)[0] == 502


def test_simple(registry):
    asset = registry.pypi()
    asset["yanked"] = 'bad "build"'
    path = "/pypi/tools/simple/"
    assert get(path)[0] == 404
    assert get(path + "demo-pkg/", "image/png")[0] == 406
    assert not registry.calls
    status, html = get(path + "Demo__Pkg/")
    assert status == 200 and b"#sha256=" in html and b'data-requires-python="&gt;=3.8"' in html
    assert b'data-yanked="bad &quot;build&quot;"' in html and b"metadata" not in html
    data = json.loads(get(path + "demo.pkg/", JSON)[1])
    [item] = data["files"]
    assert item["hashes"] == asset["hashes"] and item["yanked"] == asset["yanked"]
    assert "core-metadata" not in item and item["url"].startswith("https://" + host() + "/pypi/tools/")
    auth = "Basic " + base64.b64encode(("aws:" + token()).encode()).decode()
    assert get(urlsplit(item["url"]).path, auth=auth) == (200, registry.routes["/packages/" + asset["filename"]])


def test_invalid_requests_never_fetch(registry):
    ca.create_domain("other")
    path = "/npm/tools/"
    for name in ["..", "%2e%2e", "a%2fb", "@a%2fb%2fc", "a%00", "a%0a", "https://example.com",
                 "a/-/../b.tgz", "a/-/a%2fb.tgz", "a%2f-%2fa-1.0.0.tgz", "-/whoami", "-/v1/search"]:
        assert get(path + name)[0] == 404
    assert get("/pypi/tools/simple/../")[0] == 404
    assert get(path + "-/npm/v1/security/advisories/bulk", method="POST")[0] == 403
    assert get(path + "demo", method="PUT")[0] == 403
    assert get("/maven/tools/demo")[0] == 404
    basic = base64.b64encode(("someone:" + token()).encode()).decode()
    assert get(path + "demo", auth="Basic " + basic)[0] == 401
    assert get(path + "demo", auth="")[0] == 401
    assert get(path + "demo", auth="Bearer " + token("other"))[0] == 401
    assert get(path + "demo", policy={"Statement": [{"Effect": "Deny", "Action": "*",
                                                     "Resource": "*", "Principal": "*"}]})[0] == 403
    assert not registry.calls


@pytest.mark.parametrize("failure", ["hash", "redirect", "url", "size", "metadata", "quota"])
def test_bad_upstream(registry, monkeypatch, failure):
    from ministack.services import codeartifact_packages as packages
    asset = registry.npm("demo")
    if failure == "hash":
        registry.routes[asset] = b"broken"
    if failure == "redirect":
        registry.routes[asset] = "https://example.org/file"
    if failure == "url":
        registry.routes["/demo"]["versions"]["1.0.0"]["dist"]["tarball"] = "https://registry.npmjs.org:444" + asset
    if failure in ("size", "metadata", "quota"):
        monkeypatch.setattr(packages, {"size": "MAX_ASSET", "metadata": "MAX_METADATA", "quota": "MAX_STORAGE"}[failure], 1)
    assert get("/npm/tools" + asset)[0] in (502, 507)
    assert all(h == "registry.npmjs.org" for h, _ in registry.calls)
    assert not list(registry.directory.iterdir())
    ca.update_repository("demo", "tools", upstreams=[])
    assert get("/npm/tools/demo")[0] == 404


def test_concurrency_and_outage(registry, monkeypatch):
    from ministack.services import codeartifact_packages as packages
    asset = registry.npm("demo")

    async def many():
        return await asyncio.gather(*(read("/npm/tools" + asset) for _ in range(16)))

    assert asyncio.run(many()) == [(200, registry.routes[asset])] * 16
    assert sum(p == asset for _, p in registry.calls) == 1
    monkeypatch.setattr(packages, "TTL", 0)
    registry.routes["/demo"] = registry.routes["/missing"] = OSError()
    assert get("/npm/tools/demo")[0] == 200
    assert get("/npm/tools" + asset)[0] == 200
    assert get("/npm/tools/missing")[0] == 502


def test_disconnect(registry):
    from ministack.services import codeartifact_packages as packages
    registry.stall = asset = registry.npm("demo")

    async def disconnected():
        while not any(path == asset for _, path in registry.calls):
            await asyncio.sleep(.005)

    asyncio.run(asyncio.wait_for(read("/npm/tools" + asset, disconnect=disconnected), 2))
    assert asset in registry.closed and not list(registry.directory.iterdir())
    assert not packages._active and not packages._pending
    registry.stall = None
    assert get("/npm/tools" + asset)[0] == 200


def test_python_version_retains_other_files_and_checks_sha256(registry):
    asset = registry.pypi()
    archive = "demo_pkg-1.0.tar.gz"
    registry.routes["/packages/" + archive] = b"source"
    entry = {"filename": archive, "url": "https://files.pythonhosted.org/packages/" + archive,
             "hashes": {"sha256": hashlib.sha256(b"source").hexdigest()}}
    registry.routes["/simple/demo-pkg/"]["files"].append(entry)
    path = "/pypi/tools/packages/demo-pkg/"
    assert get(path + asset["filename"])[0] == 200
    ca.update_repository("demo", "tools", upstreams=[])
    assert get(path + archive) == (200, b"source")
    (registry.directory / entry["hashes"]["sha256"]).write_bytes(b"corrupted")
    assert get(path + archive)[0] == 502
    assert get(path + archive) == (200, b"source")


def test_other_python_files_are_fetched_when_asked_for(registry):
    asset = registry.pypi()
    archive = "demo_pkg-1.0.tar.gz"
    registry.routes["/simple/demo-pkg/"]["files"].append(
        {"filename": archive, "url": "https://files.pythonhosted.org/packages/" + archive,
         "hashes": {"sha256": "0" * 64}})
    registry.routes["/packages/" + archive] = b"other"
    path = "/pypi/tools/packages/demo-pkg/"
    assert get(path + asset["filename"])[0] == 200
    assert ("files.pythonhosted.org", "/packages/" + archive) not in registry.calls
    assert get(path + archive)[0] == 502  # the reference and its hash were kept
    assert get(path + asset["filename"])[0] == 200


def test_old_npm_names_and_malformed_entries(registry):
    asset = registry.npm("JSONStream")
    versions = registry.routes["/JSONStream"]["versions"]
    good = versions["1.0.0"]
    versions["0.9.0"] = {**good, "version": "0.9.0", "dist": {"tarball": "http://elsewhere.test/a.tgz"}}
    versions["0.8.0"] = None
    versions["0.7.0"] = {**good, "version": "0.7.0", "dist": {**good["dist"], "integrity": "md5-AAAA"}}
    status, data = get("/npm/tools/JSONStream")
    assert status == 200 and list(json.loads(data)["versions"]) == ["1.0.0"]
    assert get("/npm/tools" + asset) == (200, registry.routes[asset])
    registry.pypi()
    registry.routes["/simple/demo-pkg/"]["files"] += [None, {"filename": "demo_pkg-2.0.zip", "url": 1, "hashes": {}}]
    assert get("/pypi/tools/simple/demo-pkg/")[0] == 200


def test_cancelled_requests_do_not_free_running_workers(registry, monkeypatch):
    from ministack.services import codeartifact_packages as packages
    registry.npm("demo")
    lock, running, peak = threading.Lock(), [], []

    def slow(*args):
        with lock:
            running.append(1)
            peak.append(len(running))
        time.sleep(.2)
        with lock:
            running.pop()
        return b"{}"

    monkeypatch.setattr(packages, "_render", slow)

    async def leave():
        await asyncio.sleep(.05)

    async def many():
        for _ in range(3):
            await asyncio.gather(*(read("/npm/tools/demo", disconnect=leave) for _ in range(8)))

    asyncio.run(many())
    assert 0 < max(peak) <= 4


def test_full_store_drops_the_oldest_files(registry, monkeypatch):
    from ministack.services import codeartifact_packages as packages
    first, second = registry.npm("first"), registry.npm("second")
    assert get("/npm/tools" + first)[0] == 200
    monkeypatch.setattr(packages, "MAX_STORAGE", len(registry.routes[first]) + 10)
    assert get("/npm/tools" + second)[0] == 507
    [stored] = registry.directory.iterdir()
    os.utime(stored, (0, 0))
    assert get("/npm/tools" + second)[0] == 200
    assert not stored.exists()
    [stored] = registry.directory.iterdir()
    os.utime(stored, (0, 0))
    assert get("/npm/tools" + first) == (200, registry.routes[first])


def test_python_bad_hash(registry):
    asset = registry.pypi()
    asset["hashes"]["sha256"] = "0" * 64
    assert get("/pypi/tools/packages/demo-pkg/" + asset["filename"])[0] == 502
    assert not list(registry.directory.iterdir())


def test_persistence(registry, monkeypatch, tmp_path):
    from ministack.core import persistence
    from ministack.core.responses import AccountRegionScopedDict
    from ministack.services import codeartifact_packages as packages

    monkeypatch.setattr(persistence, "PERSIST_STATE", True)
    monkeypatch.setattr(persistence, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(packages, "_directory", lambda: tmp_path / "codeartifact-blobs")
    asset = registry.npm("demo")
    assert get("/npm/tools" + asset)[0] == 200
    ca.update_repository("demo", "tools", upstreams=[])
    persistence.save_state("codeartifact", ca.get_state())
    for attr in ("_repositories", "_tokens", "_domains"):
        monkeypatch.setattr(ca, attr, AccountRegionScopedDict())
    ca.load_persisted_state(persistence.load_state("codeartifact"))
    registry.calls.clear()
    assert get("/npm/tools" + asset) == (200, registry.routes[asset])
    assert not registry.calls


@pytest.mark.parametrize("readers,limit", [(1, 4), (4, 12)])
def test_outbound_limits(registry, readers, limit):
    assets = [registry.npm(f"pkg-{i}") for i in range(16)]
    # Warm just the indexes so all requests can start downloading at once.
    for i in range(16):
        assert get(f"/npm/tools/pkg-{i}")[0] == 200
    auth = []
    for i in range(readers):
        result = ca._get_authorization_token(f"reader-{i}", {"domain": "demo"}.get)
        auth.append("Bearer " + json.loads(result[2])["authorizationToken"])

    async def many():
        return await asyncio.gather(*(read("/npm/tools" + path, auth=auth[i % readers])
                                      for i, path in enumerate(assets)))

    assert all(status == 200 for status, _ in asyncio.run(many()))
    assert 1 < registry.peak <= limit
