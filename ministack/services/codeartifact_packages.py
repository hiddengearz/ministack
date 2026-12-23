"""Read-only npm and PyPI requests after CodeArtifact authorization."""

import asyncio
import base64
import hashlib
import html
import json
import os
import re
import ssl
import tempfile
import threading
import time
from collections import Counter, OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

import h11

from ministack.core import persistence
from ministack.core.responses import StreamingResponse

MAX_METADATA = 48 << 20
MAX_ASSET = 128 << 20
MAX_STORAGE = 2 << 30
MAX_REFERENCES = 64 << 20
EVICT_AFTER = 600
# https://docs.aws.amazon.com/codeartifact/latest/ug/external-connection-requesting-packages.html
TTL = 1800
PYPI_JSON = "application/vnd.pypi.simple.v1+json"
INSTALL = "application/vnd.npm.install-v1+json"
NPM = "registry.npmjs.org"
PYPI = "pypi.org"
FILES = "files.pythonhosted.org"

# Each VPC relay has its own event loop. Never hold the lock over a network operation.
_lock = threading.Lock()
_active = Counter()
_metadata_slots = threading.BoundedSemaphore(4)
# A cancelled request can't stop a thread, so the pool, not the request, limits this work.
_workers = ThreadPoolExecutor(4, "codeartifact")
_pending = {}
_indexes = OrderedDict()
_temp = None


class Failure(Exception):
    def __init__(self, status=502, message="Invalid or unavailable upstream package"):
        self.response = status, {}, message.encode()


def _directory():
    global _temp
    if persistence.PERSIST_STATE:
        return Path(persistence.blob_dir("codeartifact"))
    if _temp is None:
        _temp = tempfile.TemporaryDirectory(prefix="codeartifact-")
    return Path(_temp.name)


def reset():
    with _lock:
        _indexes.clear()
        if _temp is None and not persistence.PERSIST_STATE:
            return
        directory = _directory()
        for path in directory.glob("*"):
            if re.fullmatch("[a-f0-9]{64}", path.name):
                path.unlink(missing_ok=True)


async def _connect(host):
    return await asyncio.open_connection(host, 443, ssl=ssl.create_default_context())


def _url(url, host):
    if host not in (NPM, PYPI, FILES) or not isinstance(url, str) or not re.fullmatch(r"[!-~]{1,2048}", url):
        raise Failure()
    parts = urlsplit(url)
    if (parts.scheme != "https" or parts.netloc != host or parts.query or parts.fragment
            or not re.fullmatch(r"/[a-zA-Z0-9@._+%~/!-]+", parts.path)
            or any(p in ("", ".", "..") for p in unquote(parts.path)[1:].removesuffix("/").split("/"))
            or not re.fullmatch(r"/[a-zA-Z0-9@._+~/!-]+", unquote(parts.path))):
        raise Failure()
    return parts.path


async def _download(url, host, accept, limit, write):
    # Direct verified TLS, no proxy, ambient credentials, cookies or automatic redirects.
    for _ in range(4):
        path = _url(url, host)
        reader, writer = await _connect(host)
        try:
            conn = h11.Connection(h11.CLIENT)
            headers = [("Host", host), ("Accept", accept), ("Connection", "close")]
            writer.write(conn.send(h11.Request(method="GET", target=path, headers=headers))
                         + conn.send(h11.EndOfMessage()))
            await writer.drain()
            size = 0
            while True:
                event = conn.next_event()
                if event is h11.NEED_DATA:
                    conn.receive_data(await reader.read(65536))
                elif isinstance(event, h11.Response):
                    fields = dict(event.headers)
                    if event.status_code in (301, 302, 303, 307, 308):
                        url = fields.get(b"location", b"").decode("ascii")
                        break  # validate the absolute destination before reconnecting
                    if event.status_code == 404:
                        raise Failure(404, "Package not found")
                    if event.status_code != 200 or int(fields.get(b"content-length", 0)) > limit:
                        raise Failure()
                elif isinstance(event, h11.Data):
                    size += len(event.data)
                    if size > limit:
                        raise Failure(502, "Registry response too large")
                    write(event.data)
                elif isinstance(event, h11.EndOfMessage) and size:
                    return
                else:
                    raise Failure()
        finally:
            writer.close()
    raise Failure()


async def _fetch(reader, url, host, accept, limit, write):
    while True:
        with _lock:
            if sum(_active.values()) < 12 and _active[reader] < 4:
                _active[reader] += 1
                break
        await asyncio.sleep(.025)
    try:
        timeout = 45 if accept == "*/*" else 10
        await asyncio.wait_for(_download(url, host, accept, limit, write), timeout)
    finally:
        with _lock:
            _active[reader] -= 1
            if not _active[reader]:
                del _active[reader]


async def _once(key, work):
    """Followers wait across event loops. If the owner disconnects a follower takes over."""
    while True:
        with _lock:
            future = _pending.get(key)
            if future is None:
                _pending[key] = future = Future()
                break
        result = await asyncio.shield(asyncio.wrap_future(future))
        if result is not None:
            return result
    try:
        result = await work()
        future.set_result(result)
        return result
    except asyncio.CancelledError:
        future.set_result(None)
        raise
    except Exception as exc:
        future.set_exception(exc)
        raise
    finally:
        with _lock:
            del _pending[key]


def _commit(tmp, digest, size):
    with _lock:
        directory = tmp.parent
        target = directory / digest
        if not target.exists():
            stored = sorted((p.stat().st_mtime, p.stat().st_size, p) for p in directory.iterdir() if len(p.name) == 64)
            used = sum(x[1] for x in stored)
            # Drop the least recently served files. A repository keeps its reference and
            # verified hash, so the next request fetches the same bytes again.
            for served, old, path in stored:
                if used + size <= MAX_STORAGE or time.time() - served < EVICT_AFTER:
                    break
                path.unlink(missing_ok=True)
                used -= old
            if used + size > MAX_STORAGE:
                raise Failure(507, "Package storage full")
        tmp.replace(target)


async def _asset(reader, item):
    hashes = item["hashes"]

    async def fetch():
        with _lock:
            directory = _directory()
            directory.mkdir(parents=True, exist_ok=True)
        checks = {name: hashlib.new(name) for name in {*hashes, "sha256"}}
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as out:
            tmp = Path(out.name)

            def write(data):
                for check in checks.values():
                    check.update(data)
                out.write(data)

            try:
                await _fetch(reader, item["url"], item["host"], "*/*", MAX_ASSET, write)
                if any(checks[k].hexdigest() != v for k, v in hashes.items()):
                    raise Failure(502, "Package hash mismatch")
                digest = checks["sha256"].hexdigest()
                size = out.tell()
                out.close()
                _commit(tmp, digest, size)
                return digest
            finally:
                tmp.unlink(missing_ok=True)

    return await _once(("asset", tuple(sorted(hashes.items()))), fetch)


def _serve(digest, head):
    # Also check persisted bytes before the first response header goes out.
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise Failure()
    path = _directory() / digest
    os.utime(path)  # recently served files are evicted last
    check = hashlib.sha256()
    with path.open("rb") as src:
        while chunk := src.read(65536):
            check.update(chunk)
        size = src.tell()
    if check.hexdigest() != digest:
        path.unlink(missing_ok=True)  # the next request fetches it again
        raise Failure(502, "Stored package hash mismatch")
    headers = {"Content-Type": "application/octet-stream", "Content-Length": str(size)}

    async def stream(send, receive):
        with path.open("rb") as src:
            while chunk := await asyncio.to_thread(src.read, 65536):
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
        await send({"type": "http.response.body", "body": b""})

    return 200, headers, b"" if head else StreamingResponse(stream)


# New npm names are lowercase, but old ones such as JSONStream are still installed.
_NPM_NAME = re.compile(r"(?:@[a-zA-Z0-9~-][a-zA-Z0-9._~-]*/)?[a-zA-Z0-9~-][a-zA-Z0-9._~-]*")
_PROJECT = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?")
_FILE = re.compile(r"[a-zA-Z0-9@~-][a-zA-Z0-9._+!~-]{0,254}")
_SEMVER = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"
                     r"(?:-[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?(?:\+[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?")
_PY_VERSION = re.compile(r"(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?"
                         r"(?:\.post[0-9]+)?(?:\.dev[0-9]+)?(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?", re.I)


def _normalize(name):
    return re.sub("[-_.]+", "-", name).lower()


def _python_version(name, file):
    if file.endswith(".whl"):
        parts = file[:-4].split("-")
        if (len(parts) not in (5, 6) or (len(parts) == 6 and not re.fullmatch(r"[0-9][a-zA-Z0-9_]*", parts[2]))
                or any(not re.fullmatch(r"[a-zA-Z0-9_]+(?:[.][a-zA-Z0-9_]+)*", tag) for tag in parts[-3:])):
            return
        project, version = parts[:2]
    elif file.endswith((".tar.gz", ".zip")):
        project, _, version = file.removesuffix(".tar.gz").removesuffix(".zip").rpartition("-")
    else:
        return
    if _PROJECT.fullmatch(project) and _normalize(project) == name and _PY_VERSION.fullmatch(version):
        return version


def _parse(fmt, path):
    if fmt == "npm":
        name, sep, file = path.partition("/-/")
        if (len(name) <= 214 and _NPM_NAME.fullmatch(name) and ".." not in name
                and name not in ("-", "node_modules", "favicon.ico")):
            if not sep:
                return name, ""
            prefix = name.split("/")[-1] + "-"
            if (file.startswith(prefix) and file.endswith(".tgz") and _FILE.fullmatch(file)
                    and _SEMVER.fullmatch(file[len(prefix):-4])):
                return name, file
    elif fmt == "pypi":
        route, _, tail = path.partition("/")
        project, _, file = tail.partition("/")
        if len(project) <= 200 and _PROJECT.fullmatch(project):
            name = _normalize(project)
            if route == "simple" and not file:
                return name, ""
            if route == "packages" and _FILE.fullmatch(file) and _python_version(name, file):
                return name, file
    raise Failure(404, "Package not found")


def _npm_hashes(dist):
    hashes = {}
    if sri := dist.get("integrity"):
        algorithm, _, encoded = sri.partition("-")
        if algorithm not in ("sha512", "sha384", "sha256", "sha1"):
            raise Failure()
        value = base64.b64decode(encoded, validate=True)
        if len(value) != hashlib.new(algorithm).digest_size:
            raise Failure()
        hashes[algorithm] = value.hex()
    if sha := dist.get("shasum"):
        if not re.fullmatch("[a-f0-9]{40}", sha) or hashes.get("sha1", sha) != sha:
            raise Failure()
        hashes["sha1"] = sha
    if not hashes:
        raise Failure()
    return hashes


def _npm_item(name, version, manifest):
    if not _SEMVER.fullmatch(version) or manifest["version"] != version or manifest["name"] != name:
        return None
    dist = manifest["dist"]
    url = dist["tarball"]
    file = f"{name.split('/')[-1]}-{version}.tgz"
    if not _FILE.fullmatch(file) or unquote(_url(url, NPM)) != f"/{name}/-/{file}":
        return None
    # Store the registry manifest as text, outside MiniStack's persistence object hooks.
    return dict(version=version, url=url, host=NPM, hashes=_npm_hashes(dist),
                manifest=json.dumps(manifest, separators=(",", ":")))


def _npm(name, data):
    if data["name"] != name:
        raise Failure()
    items = {}
    for version, manifest in data.pop("versions").items():
        try:
            item = _npm_item(name, version, manifest)
        except (Failure, ValueError, KeyError, TypeError, AttributeError):
            continue  # one malformed old version must not hide the others
        if item:
            items[f"{name.split('/')[-1]}-{version}.tgz"] = item
    return items, data


def _pypi_item(name, entry):
    file = entry["filename"]
    if not _FILE.fullmatch(file) or not (version := _python_version(name, file)):
        return None
    url = entry["url"]
    sha = entry["hashes"]["sha256"]
    if not re.fullmatch("[0-9a-f]{64}", sha) or unquote(_url(url, FILES)).split("/")[-1] != file:
        return None
    info = {k: entry[k] for k in ("requires-python", "yanked", "size", "upload-time") if k in entry}
    if any(not isinstance(v, (str, int, type(None))) for v in info.values()):
        return None
    return dict(version=version, url=url, host=FILES, hashes={"sha256": sha}, info=info)


def _pypi(name, data):
    if _normalize(data["name"]) != name:
        raise Failure()
    items = {}
    for entry in data["files"]:
        try:
            item = _pypi_item(name, entry)
        except (Failure, ValueError, KeyError, TypeError, AttributeError):
            continue
        if item:
            items[entry["filename"]] = item
    return items, {}


async def _index(reader, repo, fmt, name):
    key = (repo["arn"], repo["createdTime"], fmt, name)
    with _lock:
        cached = _indexes.get(key)
        if cached and time.monotonic() - cached[0] < TTL:
            return cached[2]

    async def load():
        if fmt == "npm":
            host, path, accept = NPM, "/" + quote(name, safe="@"), "application/json"
        else:
            host, path, accept = PYPI, f"/simple/{name}/", PYPI_JSON
        raw = bytearray()

        def parse():
            parser = _npm if fmt == "npm" else _pypi
            return parser(name, json.loads(raw))

        while not _metadata_slots.acquire(blocking=False):
            await asyncio.sleep(.025)
        try:
            await _fetch(reader, f"https://{host}{path}", host, accept, MAX_METADATA, raw.extend)
            result = await asyncio.get_running_loop().run_in_executor(_workers, parse)
        except (OSError, asyncio.TimeoutError, h11.ProtocolError, ValueError, KeyError, TypeError,
                AttributeError, RecursionError) as exc:
            raise Failure() from exc
        finally:
            _metadata_slots.release()
        if not result[0]:
            raise Failure()
        with _lock:
            _indexes.pop(key, None)
            _indexes[key] = time.monotonic(), len(raw), result
            while sum(x[1] for x in _indexes.values()) > 64 << 20 or len(_indexes) > 256:
                _indexes.popitem(last=False)
        return result

    return await _once(key, load)


def _sources(repo, fmt, seen):
    # Depth first, first match wins. https://docs.aws.amazon.com/codeartifact/latest/ug/repo-upstream-search-order.html
    from ministack.services import codeartifact as ca

    if repo["arn"] in seen or len(seen) >= 25:
        return
    seen.add(repo["arn"])
    yield repo, False
    for name in repo["upstreams"][:10]:
        upstream = ca._repositories.get(ca._key(repo["domainName"], name))
        if upstream:
            yield from _sources(upstream, fmt, seen)
    if any(ca.EXTERNAL_CONNECTIONS[c] == fmt for c in repo["externalConnections"]):
        yield repo, True


async def _resolve(reader, repo, fmt, name, file):
    project = f"{fmt}/{name}"
    items, extra = {}, {}
    error = Failure(404, "Package not found")
    # Each format has only one public registry. Retry neither a failed lookup
    # nor a successful one while traversing other branches of the same graph.
    public_checked = False
    for source, external in _sources(repo, fmt, set()):
        if external:
            if public_checked:
                continue
            public_checked = True
            try:
                found, metadata = await _index(reader, source, fmt, name)
            except Failure as exc:
                if exc.response[0] != 404:
                    error = Failure()
                continue
            if not extra:
                extra = metadata
        else:
            found = source.get("packages", {}).get(project, {})
        for key, item in found.items():
            if key not in items:
                items[key] = item
            elif fmt == "pypi" and external and item["hashes"] == items[key]["hashes"]:
                items[key] = {**items[key], "info": item["info"]}
        if file in items:
            # Only import siblings from the same source. A lower-priority repository
            # must never gain references reachable only through a different branch.
            await _retain(reader, repo, source, project, found, file)
            items[file] = repo["packages"][project][file]
            break
    if not items or (file and file not in items):
        raise error
    return items, extra


async def _retain(reader, repo, source, project, items, file):
    # Only the requester and external store retain a version, not intermediate repositories.
    # https://docs.aws.amazon.com/codeartifact/latest/ug/repo-upstream-behavior.html
    # AWS imports every file of a Python version. A large release has dozens of wheels, so the
    # others are kept as verified references here and their bytes are fetched when first asked for.
    # https://docs.aws.amazon.com/codeartifact/latest/ug/python-upstream-external-connections-request.html
    from ministack.services import codeartifact as ca

    digest = items[file].get("digest")
    if digest and (_directory() / digest).is_file():
        if repo is source:
            return
    else:
        digest = await _asset(reader, items[file])
    version = items[file]["version"]
    stored = source.get("packages", {}).get(project, {})
    release = {k: stored.get(k, v) for k, v in items.items() if v["version"] == version}
    if len(release) > 256:
        raise Failure(502, "Too many package assets")
    release[file] = {**release[file], "digest": digest}
    sizes = {k: len(json.dumps(v)) + len(k) for k, v in release.items()}
    with _lock:
        used = sum(r.get("packageBytes", 0) for r in ca._repositories.all_values())
        updates = []
        for target in ([repo] if source is repo else [source, repo]):
            retained = target.get("packages", {}).get(project, {})
            if any(k in retained and retained[k]["hashes"] != v["hashes"] for k, v in release.items()):
                raise Failure(502, "Package asset changed")
            added = sum(sizes[k] for k in release if k not in retained)
            used += added
            if used > MAX_REFERENCES:
                raise Failure(507, "Package metadata storage full")
            updates.append((target, {**release, **retained, file: release[file]}, added))
        for target, entries, added in updates:
            target["packageBytes"] = target.get("packageBytes", 0) + added
            target["packages"] = {**target.get("packages", {}), project: entries}


def _media(fmt, accept):
    # https://docs.aws.amazon.com/codeartifact/latest/ug/python-compatibility.html
    supported = {"*/*": "text/html", "text/html": "text/html", PYPI_JSON: PYPI_JSON,
                 "application/vnd.pypi.simple.v1+html": "application/vnd.pypi.simple.v1+html"}
    if fmt == "npm":
        supported = {INSTALL: INSTALL, "application/json": "application/json", "*/*": "application/json"}
    best, quality = None, 0
    for part in accept.lower().split(","):
        kind, *params = part.strip().split(";")
        kind = kind.strip().replace(".latest+", ".v1+")
        q = next((p.strip()[2:] for p in params if p.strip().startswith("q=")), "1")
        if kind in supported and re.fullmatch("[01](?:[.][0-9]+)?", q) and quality < float(q) <= 1:
            best, quality = supported[kind], float(q)
    if not best:
        raise Failure(406, "Not acceptable")
    return best


def _render(fmt, name, items, extra, base, media):
    if fmt == "npm":
        versions = {}
        for file, item in items.items():
            manifest = json.loads(item["manifest"])
            manifest["dist"]["tarball"] = f"{base}{name}/-/{file}"
            if media == INSTALL:
                if any(k in manifest.get("scripts", {}) for k in ("preinstall", "install", "postinstall")):
                    manifest["hasInstallScript"] = True
                manifest = {k: v for k, v in manifest.items() if k in (
                    "name", "version", "dist", "dependencies", "devDependencies", "optionalDependencies",
                    "peerDependencies", "peerDependenciesMeta", "bundleDependencies", "bin", "directories",
                    "engines", "os", "cpu", "libc", "deprecated", "hasInstallScript", "_hasShrinkwrap")}
            versions[item["version"]] = manifest
        tags = {k: v for k, v in extra.get("dist-tags", {}).items() if v in versions}
        tags.setdefault("latest", max(versions, key=lambda v: [int(n) for n in re.split("[-+]", v)[0].split(".")]))
        data = dict(extra) if media != INSTALL else {}
        data.update({"name": name, "versions": versions, "dist-tags": tags})
    else:
        files = []
        lines = ["<!DOCTYPE html><html><body>"]
        for file, item in items.items():
            url = f"{base}packages/{name}/{file}"
            info = item["info"]
            if media == PYPI_JSON:
                files.append(dict(info, filename=file, url=url, hashes=item["hashes"]))
                continue
            attrs = ""
            if req := info.get("requires-python"):
                attrs += f' data-requires-python="{html.escape(req)}"'
            yanked = info.get("yanked", False)
            if yanked is not False:
                reason = html.escape(yanked) if isinstance(yanked, str) else ""
                attrs += f' data-yanked="{reason}"'
            lines.append(f'<a href="{url}#sha256={item["hashes"]["sha256"]}"{attrs}>{file}</a><br>')
        if media != PYPI_JSON:
            return "\n".join([*lines, "</body></html>"]).encode()
        data = {"meta": {"api-version": "1.1"}, "name": name, "files": files,
                "versions": sorted({item["version"] for item in items.values()})}
    return json.dumps(data, separators=(",", ":")).encode()


async def _read(repo, fmt, path, base, accept, reader, head):
    # https://docs.aws.amazon.com/codeartifact/latest/ug/npm-commands.html
    if fmt == "npm" and path == "-/ping":
        return 200, {"Content-Type": "application/json"}, b"{}"
    name, file = _parse(fmt, path)
    if not file:
        media = _media(fmt, accept)
    items, extra = await _resolve(reader, repo, fmt, name, file)
    if file:
        return await asyncio.get_running_loop().run_in_executor(_workers, _serve, items[file]["digest"], head)
    body = await asyncio.get_running_loop().run_in_executor(_workers, _render, fmt, name, items, extra, base, media)
    return 200, {"Content-Type": media, "Content-Length": str(len(body)), "Vary": "Accept"}, body


async def read(repo, fmt, path, base, accept, key, head, receive):
    async def disconnected():
        while (await receive())["type"] != "http.disconnect":
            await asyncio.sleep(0)

    reader = (repo["domainOwner"], key)
    job = asyncio.create_task(_read(repo, fmt, path, base, accept, reader, head))
    watcher = asyncio.create_task(disconnected()) if receive else None
    tasks = [job, watcher] if watcher else [job]
    try:
        done, _ = await asyncio.wait(tasks, timeout=90, return_when=asyncio.FIRST_COMPLETED)
        if job not in done:
            raise Failure(502, "Package transfer interrupted")
        status, headers, body = job.result()
    except Failure as exc:
        status, headers, body = exc.response
    except (OSError, asyncio.TimeoutError, h11.ProtocolError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        status, headers, body = Failure().response
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return status, headers, b"" if head else body
