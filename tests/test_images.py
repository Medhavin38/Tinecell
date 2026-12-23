import asyncio
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import tinecell
from tinecell.images import _ARCH, _parse


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 50))


def layer(*entries, mode="w:gz"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as t:
        for name, content, *attrs in entries:
            i = tarfile.TarInfo(name.rstrip("/"))
            i.type, i.mode = (tarfile.DIRTYPE, 0o755) if name.endswith("/") else (tarfile.REGTYPE, 0o644)
            i.size = len(content)
            for k, v in (attrs[0] if attrs else {}).items():
                setattr(i, k, v)
            t.addfile(i, io.BytesIO(content))
    return buf.getvalue()


class Registry:
    def __init__(self):
        self.blobs, self.manifests, self.requests, self.corrupt = {}, {}, [], set()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, body, code=200, **headers):
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k.replace("_", "-"), v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                outer.requests.append(self.path)
                me, last = f"http://127.0.0.1:{outer.port}", self.path.split("/")[-1]
                if self.path.startswith("/token"):
                    return self.reply(b'{"token": "T"}')
                if self.path.startswith("/cdn/"):
                    if self.headers["Authorization"]:
                        return self.reply(b"leaked token", 400)
                    body = outer.blobs[last]
                    if last in outer.corrupt:
                        outer.corrupt.remove(last)
                        body = body[:-1] + b"?"
                    return self.reply(body)
                if self.headers["Authorization"] != "Bearer T":
                    return self.reply(b"", 401, WWW_Authenticate=f'Bearer realm="{me}/token",service="s"')
                if "/blobs/" in self.path:
                    return self.reply(b"", 307, Location=f"{me}/cdn/{last}")
                return self.reply(outer.manifests[last]) if last in outer.manifests else self.reply(b"", 404)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def add(self, data):
        d = "sha256:" + hashlib.sha256(data).hexdigest()
        self.blobs[d] = data
        return {"digest": d, "size": len(data)}

    def push(self, tag, *layers, arch=_ARCH, **config):
        cfg = self.add(json.dumps({"os": "linux", "architecture": arch, "config": config}).encode())
        manifest = json.dumps({"schemaVersion": 2, "config": cfg, "layers": [self.add(x) for x in layers]}).encode()
        digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        index = {"manifests": [{"digest": "sha256:" + "0" * 64, "platform": {"os": "unknown", "architecture": "unknown"}},
                               {"digest": digest, "platform": {"os": "linux", "architecture": arch}}]}
        self.manifests[digest], self.manifests[tag] = manifest, json.dumps(index).encode()
        return f"127.0.0.1:{self.port}/test/app:{tag}"


@pytest.fixture(scope="module")
def registry():
    r = Registry()
    yield r
    r.server.shutdown()


@pytest.fixture(scope="module")
def store():
    d = tempfile.mkdtemp(dir="/images")
    yield d
    shutil.rmtree(d)


@pytest.fixture(scope="module")
def base():
    return subprocess.run(["tar", "-C", "/images/base", "-cf", "-", "--exclude=./usr/share", "."], capture_output=True, check=True).stdout


@pytest.fixture(scope="module")
def image(registry, store, base):
    empty = layer()
    ref = registry.push(
        "v1", base, empty,
        layer(("app/", b""), ("app/keep", b"1"), ("app/gone", b"1"), ("app/dir/", b""), ("app/dir/old", b"1"), ("app/swap/", b""), ("app/swap/old", b"1"),
              ("app/own", b"1", {"uid": 1000, "gid": 1001, "mode": 0o4750}), ("app/sym", b"", {"type": tarfile.SYMTYPE, "linkname": "keep"}),
              ("app/hard", b"", {"type": tarfile.LNKTYPE, "linkname": "app/keep"})),
        layer(("app/.wh.gone", b""), ("app/.wh.dir", b""), ("app/swap/.wh..wh..opq", b""), ("app/swap/new", b"2"), ("app/keep2", b"2")),
        empty,
        Env=["PATH=/app:/usr/bin:/bin", "GREETING=a=b c"], WorkingDir="/app", Cmd=["nothing"],
    )
    return tinecell.pull(ref, store=store)


def test_files_match_the_image(orch, image):
    async def go():
        env = await orch.create(image)
        r = await env.step("pwd; echo $GREETING $PATH $HOME; echo *; echo swap/*; stat -c '%u %g %a %s %h' own keep; readlink sym; cat hard; git --version | cut -c1-3")
        assert r.stdout == "/app\na=b c /app:/usr/bin:/bin /root\nhard keep keep2 own swap sym\nswap/new\n1000 1001 4750 1 1\n0 0 644 1 2\nkeep\n1git\n", r
        kid = await env.fork()
        assert (await kid.step("pwd; echo $GREETING", env={"GREETING": "x"})).stdout == "/app\nx\n"
        assert (await kid.step("pwd", cwd="/tmp")).stdout == "/tmp\n"
        await kid.step("rm -r swap keep")
        await kid.reset()
        assert (await kid.step("ls swap keep")).stdout == "keep\n\nswap:\nnew\n"
        assert (await env.step("python3 -c 'import socket; print(socket.gethostbyname(\"localhost\"), socket.gethostbyname(\"sandbox\"))'")).stdout == "127.0.0.1 127.0.0.1\n"

    run(go())


def test_layers_are_shared_and_cached(orch, registry, store, base, image):
    registry.requests.clear()
    assert tinecell.pull(image.ref, store=store) == image and not registry.requests
    second = tinecell.pull(registry.push("v2", base, layer(("only2", b"2"))), store=store)
    assert second.layers[-1] == image.layers[-1]
    base_digest = "sha256:" + os.path.basename(image.layers[-1])
    assert not any(base_digest in r for r in registry.requests)
    registry.push("v2", base, layer(("only3", b"3")))
    assert tinecell.pull(second.ref, store=store) == second
    third = tinecell.pull(second.ref, store=store, refresh=True)

    async def go():
        mounts = open("/proc/mounts").read().count(f"/run/tinecell/tinecell-{os.getpid()}-")
        for img, name in ((second, "only2"), (third, "only3"), (image, "app")):
            assert (await (await orch.create(img)).step(f"ls -d /only* /app 2>/dev/null")).stdout == f"/{name}\n"
        assert open("/proc/mounts").read().count(f"/run/tinecell/tinecell-{os.getpid()}-") <= mounts + 1

    run(go())


def test_bad_downloads(registry, store):
    good = layer(("f", b"retry me"))
    ref = registry.push("flaky", good)
    registry.corrupt.add(registry.add(good)["digest"])
    assert tinecell.pull(ref, store=store)
    evil = layer(("f", b"never right"))
    ref = registry.push("tampered", evil)
    registry.blobs[registry.add(evil)["digest"]] = b"something else"
    with pytest.raises(RuntimeError, match="does not match its digest"):
        tinecell.pull(ref, store=store)
    with pytest.raises(RuntimeError, match="unpacking"):
        tinecell.pull(registry.push("garbage", b"not a tar file at all" * 100), store=store)
    with pytest.raises(RuntimeError, match="404"):
        tinecell.pull(f"127.0.0.1:{registry.port}/test/app:missing", store=store)
    with pytest.raises(RuntimeError, match="s390x"):
        tinecell.pull(registry.push("mainframe", good, arch="s390x"), store=store)
    with pytest.warns(UserWarning, match="USER postgres"):
        tinecell.pull(registry.push("user", good, User="postgres"), store=store)
    assert not [n for n in os.listdir(f"{store}/layers") if n.startswith("tmp-")]
    assert os.stat(store).st_mode & 0o077 == 0


def test_hostile_layer_stays_in_its_directory(registry, store):
    victim = tempfile.mkdtemp(dir="/images")
    link = {"type": tarfile.SYMTYPE, "linkname": victim}
    for i, entries in enumerate([
        [("../../../../../../.." + victim + "/a", b"x")],
        [(victim + "/b", b"x")],
        [("esc", b"", link), ("esc/c", b"x")],
        [("esc", b"", link), ("esc/.wh.keep", b"")],
        [("d/", b""), ("d/esc", b"", link), ("d/esc/.wh..wh..opq", b"")],
    ]):
        open(f"{victim}/keep", "w").close()
        try:
            tinecell.pull(registry.push(f"evil{i}", layer(*entries)), store=store)
        except RuntimeError as e:
            assert "unpacking" in str(e)
        assert os.listdir(victim) == ["keep"], entries
        assert not os.listxattr(victim)
    shutil.rmtree(victim)


def test_references():
    d = "sha256:" + "a" * 64
    for ref, want in {
        "python": ("registry-1.docker.io", "library/python", "latest"),
        "python:3.12-slim": ("registry-1.docker.io", "library/python", "3.12-slim"),
        "docker.io/swebench/x_1776_y:v1": ("registry-1.docker.io", "swebench/x_1776_y", "v1"),
        "ghcr.io/a/b/c": ("ghcr.io", "a/b/c", "latest"),
        "localhost:5000/a:b@" + d: ("localhost:5000", "a", d),
    }.items():
        assert _parse(ref) == want
    for bad in ("", "UPPER", "a b", "a/../../etc", "a:../x", "a@sha256:../../x", "a@md5:abc"):
        with pytest.raises(ValueError):
            _parse(bad)
