import base64
import hashlib
import http.client
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass

STORE = "/var/lib/tinecell"
_ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())
_INDEX = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
_MANIFEST = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")


@dataclass(frozen=True)
class Image:
    ref: str
    layers: list[str]
    env: dict[str, str]
    workdir: str


def pull(ref: str, *, store: str = STORE, auth: tuple[str, str] | None = None, refresh: bool = False) -> Image:
    cached = os.path.join(store, "refs", hashlib.sha256(ref.encode()).hexdigest() + ".json")
    if not refresh and os.path.exists(cached):
        with open(cached) as f:
            image = Image(**json.load(f))
        if all(map(os.path.isdir, image.layers)):
            return image

    os.makedirs(store, mode=0o700, exist_ok=True)
    for d in ("layers", "refs"):
        os.makedirs(os.path.join(store, d), mode=0o700, exist_ok=True)

    host, repo, version = _parse(ref)
    registry = _Registry(host, repo, auth)
    manifest = _manifest(registry, version, ref)
    config = json.loads(registry.blob(manifest["config"]["digest"]))
    if (config.get("os", "linux"), config.get("architecture", _ARCH)) != ("linux", _ARCH):
        raise RuntimeError(f"{ref} is for {config.get('os')}/{config.get('architecture')}, but this machine is linux/{_ARCH}")

    digests = [layer["digest"] for layer in manifest["layers"]]
    with ThreadPoolExecutor(4) as pool:
        paths = list(pool.map(lambda d: _layer(registry, d, os.path.join(store, "layers")), digests))
    settings = config.get("config") or {}
    if settings.get("User") not in (None, "", "0", "root", "0:0", "root:root"):
        warnings.warn(f"{ref} sets USER {settings['User']}; tinecell runs steps as the sandbox's root", stacklevel=2)
    image = Image(
        ref=ref,
        layers=list(dict.fromkeys(reversed(paths))),
        env=dict(e.split("=", 1) for e in settings.get("Env") or [] if "=" in e),
        workdir=settings.get("WorkingDir") or "/",
    )
    fd, tmp = tempfile.mkstemp(dir=os.path.join(store, "refs"))
    with open(fd, "w") as f:
        json.dump(asdict(image), f)
    os.replace(tmp, cached)
    return image


def _parse(ref: str) -> tuple[str, str, str]:
    name, _, digest = ref.partition("@")
    host, slash, repo = name.partition("/")
    if not slash or not ("." in host or ":" in host or host == "localhost"):
        host, repo = "docker.io", name
    repo, _, tag = repo.partition(":")
    if host in ("docker.io", "index.docker.io"):
        host, repo = "registry-1.docker.io", repo if "/" in repo else f"library/{repo}"
    parts = (r"[\w.-]+(:\d+)?", host), (r"[a-z0-9]+((\.|_|__|-+|/)[a-z0-9]+)*", repo), (r"\w[\w.-]*", tag or "latest")
    if not all(re.fullmatch(pattern, part) for pattern, part in parts):
        raise ValueError(f"not an image reference: {ref!r}")
    if digest:
        _hex(digest)
    return host, repo, digest or tag or "latest"


def _hex(digest: str) -> str:
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError(f"unsupported digest: {digest!r}")
    return digest[7:]


def _manifest(registry: "_Registry", version: str, ref: str) -> dict:
    m = registry.manifest(version)
    if "manifests" in m:
        platforms = [(p.get("os"), p.get("architecture")) for p in (e.get("platform", {}) for e in m["manifests"])]
        if ("linux", _ARCH) not in platforms:
            names = sorted({f"{o}/{a}" for o, a in platforms if o != "unknown"})
            raise RuntimeError(f"{ref} has no linux/{_ARCH} version, only {', '.join(names)}")
        m = registry.manifest(m["manifests"][platforms.index(("linux", _ARCH))]["digest"])
    if "layers" not in m:
        raise RuntimeError(f"{ref} uses an unsupported manifest format: {m.get('mediaType') or m.get('schemaVersion')}")
    return m


class _Registry:
    def __init__(self, host: str, repo: str, auth: tuple[str, str] | None):
        scheme = "http" if re.match(r"(localhost|127\.0\.0\.1)(:|$)", host) else "https"
        self.base, self.repo, self.auth = f"{scheme}://{host}/v2/{repo}", repo, auth
        self.header: str | None = None

    def get(self, path: str, accept: str = "*/*"):
        for attempt in range(2):
            req = urllib.request.Request(f"{self.base}/{path}", headers={"Accept": accept})
            if self.header:
                req.add_unredirected_header("Authorization", self.header)
            try:
                return urllib.request.urlopen(req, timeout=60)
            except urllib.error.HTTPError as e:
                if e.code != 401 or attempt:
                    raise RuntimeError(f"{self.base}/{path}: HTTP {e.code} {e.reason}") from None
                self.header = self._login(e.headers.get("WWW-Authenticate", ""))
        raise AssertionError

    def _login(self, challenge: str) -> str:
        basic = "Basic " + base64.b64encode(":".join(self.auth).encode()).decode() if self.auth else None
        if challenge.lower().startswith("basic") and basic:
            return basic
        fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        if "realm" not in fields:
            raise RuntimeError(f"{self.base} needs a login; pass auth=(user, password)")
        query = {"service": fields.get("service", ""), "scope": f"repository:{self.repo}:pull"}
        req = urllib.request.Request(f"{fields['realm']}?{urllib.parse.urlencode(query)}")
        if basic:
            if req.type != "https":
                raise RuntimeError(f"refusing to send a password to {fields['realm']}")
            req.add_unredirected_header("Authorization", basic)
        with urllib.request.urlopen(req, timeout=60) as r:
            reply = json.load(r)
        return "Bearer " + (reply.get("token") or reply["access_token"])

    def manifest(self, version: str) -> dict:
        with self.get(f"manifests/{version}", ", ".join(_INDEX + _MANIFEST)) as r:
            body = r.read()
        if version.startswith("sha256:") and hashlib.sha256(body).hexdigest() != _hex(version):
            raise RuntimeError(f"manifest {version} does not match its digest")
        return json.loads(body)

    def blob(self, digest: str) -> bytes:
        with tempfile.TemporaryFile() as f:
            self.download(digest, f)
            f.seek(0)
            return f.read()

    def download(self, digest: str, out) -> None:
        for attempt in range(3):
            out.seek(0)
            out.truncate()
            h = hashlib.sha256()
            try:
                with self.get(f"blobs/{digest}") as r:
                    while chunk := r.read(1 << 20):
                        h.update(chunk)
                        out.write(chunk)
                if h.hexdigest() == _hex(digest):
                    return out.flush()
                error: Exception = RuntimeError("does not match its digest")
            except (OSError, http.client.HTTPException) as e:
                error = e
        raise RuntimeError(f"downloading {digest} from {self.base}: {error}") from error


def _layer(registry: _Registry, digest: str, layers: str) -> str:
    target = os.path.join(layers, _hex(digest))
    if os.path.isdir(target):
        return target
    tmp = tempfile.mkdtemp(dir=layers, prefix="tmp-")
    try:
        with tempfile.NamedTemporaryFile(dir=layers, prefix="tmp-") as blob:
            registry.download(digest, blob)
            r = subprocess.run(["tar", "-xpf", blob.name, "-C", tmp, "--numeric-owner"], capture_output=True, text=True, umask=0o022)
        if r.returncode:
            raise RuntimeError(f"unpacking {digest}: {r.stderr.strip()[-500:]}")
        _convert_whiteouts(tmp)
        os.chmod(tmp, 0o755)
        try:
            os.rename(tmp, target)
        except OSError:
            if not os.path.isdir(target):
                raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return target


def _convert_whiteouts(root: str) -> None:
    for parent, _, files in os.walk(root):
        for name in files:
            if name.startswith(".wh."):
                path = os.path.join(parent, name)
                os.unlink(path)
                if name == ".wh..wh..opq":
                    os.setxattr(parent, "trusted.overlay.opaque", b"y")
                elif not name.startswith(".wh..wh."):
                    os.mknod(os.path.join(parent, name[4:]), 0o020000, 0)
