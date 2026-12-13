"""Turn one real npm release into one synthetic variant that cannot run.

Both classes go through exactly this pipeline, so nothing but the template tells them apart:

* unpacked with the same hostile-archive limits as any package;
* native binaries and documentation dropped;
* every script file starts with a deliberate syntax error, so none of it can be executed;
* package.json: a reserved name, ``private`` (npm will not publish it), an ``os`` nothing
  matches (npm will not install it), every script disabled, origin fields removed;
* repacked with fixed timestamps, owners, modes and file order;
* the fields that would find the original in one lookup are blurred: its name is replaced in
  the code, the version keeps only its major number, and the creation time and release count
  are jittered. The file contents still identify it to anyone who indexed the registry.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import random
import re
import tarfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from feeds.download import unpacked
from subnet.miner.features import popular
from subnet.protocol.models import Release

SCOPE = "@wm-synthetic"
MARK = "wardmoth synthetic sample: deliberately unparseable, must never run"
HEADERS = {(".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx"): f"}}{{ /* {MARK} */\n",
           (".py", ".pyw", ".pth"): f")( # {MARK}\n",
           (".sh", ".bash"): f"exit 0 # {MARK}\n",
           (".bat", ".cmd"): f"exit /b 0 & rem {MARK}\r\n",
           (".ps1",): f"exit 0 # {MARK}\r\n"}
DISABLED = "exit 0 #wardmoth-inert# "
DROP = (".exe", ".dll", ".so", ".dylib", ".node", ".bin", ".scr", ".msi", ".jar", ".apk", ".wasm", ".md", ".markdown")
ORIGIN = ("repository", "homepage", "bugs", "author", "contributors", "maintainers", "funding", "keywords",
          "publishConfig", "bin", "man", "directories", "_id", "_from", "_resolved", "gitHead")
WORDS = ("amber ash birch brisk cedar cobalt copper coral dune ember fern flint frost gale glade harbor hazel iris "
         "ivy jade juniper kestrel lark linen lumen maple marsh mesa moss nectar onyx opal orchid otter pebble pine "
         "plume quartz quill raven reed ridge river sable sage slate sorrel spruce stone tamber thistle tide umber "
         "vale willow wren yarrow zephyr").split()
MAX_FILES = 200
MAX_PACKED = 400 * 1024


class Unsuitable(Exception):
    """This base release cannot be turned into a variant; take another."""


@dataclass
class Variant:
    data: bytes
    sha256: str
    release: Release
    label: int
    template: str


def _fill(text: str, rnd: random.Random, bound: dict) -> str:
    def b64(m: re.Match) -> str:
        return base64.b64encode(m.group(1).encode()).decode()
    text = re.sub(r"\{b64:((?:[^{}]|\{[^{}]*\})*)\}", b64, text)
    for key, value in bound.items():
        text = text.replace("{" + key + "}", value)
    return text


def _lookalike(rnd: random.Random) -> str:
    names = sorted(n for n in popular("npm")[0] if re.fullmatch(r"[a-z][a-z-]{5,14}", n))
    for _ in range(200):
        name = rnd.choice(names)
        i = rnd.randrange(1, len(name) - 1)
        typo = rnd.choice([name[:i] + name[i + 1:], name[:i] + name[i] + name[i:], name[:i] + name[i + 1] + name[i] + name[i + 2:]])
        if typo not in popular("npm")[0] and typo != name:
            return typo
    raise Unsuitable("no lookalike name")


def read_base(data: bytes) -> dict[str, bytes]:
    """Path (inside ``package/``) -> bytes, for the files a variant keeps."""
    files: dict[str, bytes] = {}
    with unpacked(data) as ex:
        if ex.skipped:
            raise Unsuitable("the archive has entries that were refused")
        if len(ex.files) > MAX_FILES:
            raise Unsuitable("too many files")
        for rel in ex.files:
            inner = rel.split("/", 1)[1] if "/" in rel else rel
            if inner.lower().endswith(DROP):
                continue
            files[inner] = (ex.root / rel).read_bytes()
    if "package.json" not in files:
        raise Unsuitable("no package.json")
    return files


def pack(files: dict[str, bytes]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name in sorted(files):
            info = tarfile.TarInfo("package/" + name)
            info.size, info.mtime, info.mode, info.uid, info.gid = len(files[name]), 0, 0o644, 0, 0
            tar.addfile(info, io.BytesIO(files[name]))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, filename="") as z:
        z.write(raw.getvalue())
    return out.getvalue()


def _entry(files: dict[str, bytes], manifest: dict) -> str:
    main = str(manifest.get("main") or "index.js").removeprefix("./")
    for candidate in (main, main + ".js", main + "/index.js", "index.js"):
        if candidate in files and candidate.endswith((".js", ".cjs", ".mjs")):
            return candidate
    code = sorted(f for f in files if f.endswith((".js", ".cjs", ".mjs")))
    if not code:
        raise Unsuitable("no JavaScript to carry a mutation")
    return code[0]


def _blur(old: dict, rnd: random.Random, now: datetime) -> dict:
    """Keep what the detector learns from (age, history length, major jumps) only roughly."""
    created = old.get("created")
    try:
        age = now - datetime.fromisoformat(str(created).replace("Z", "+00:00"))
        created = (now - age * rnd.uniform(0.85, 1.15) - timedelta(hours=rnd.uniform(0, 72))).isoformat(timespec="seconds")
        created = created.replace("+00:00", "Z")
    except (ValueError, TypeError):
        created = None
    previous = str(old.get("previous_version") or "").split(".")[0]
    return {"created": created, "version_count": max(1, int(old.get("version_count") or 1) + rnd.randrange(-2, 3)),
            "previous_version": f"{previous}.0.0" if previous.isdigit() else None}


def mutate(base: Release, data: bytes, template: dict, rnd: random.Random, *, now: datetime | None = None) -> Variant:
    files = read_base(data)
    try:
        manifest = json.loads(files["package.json"].decode("utf-8"))
        assert isinstance(manifest, dict)
    except (ValueError, AssertionError) as exc:
        raise Unsuitable("package.json is not an object") from exc
    now = now or datetime.now(timezone.utc)
    w, w2 = rnd.sample(WORDS, 2)
    bound = {"w": w, "w2": w2, "v": "_" + rnd.choice(WORDS) + rnd.choice(("Data", "Info", "Ref", "Value", "Ctx")),
             "n": str(rnd.randrange(1, 255))}

    entry = _entry(files, manifest)
    if template.get("append"):
        files[entry] = files[entry] + _fill(template["append"], rnd, bound).encode()
    for path, code in (template.get("files") or {}).items():
        files[_fill(path, rnd, bound)] = _fill(code, rnd, bound).encode()

    identity = template.get("identity")
    if identity == "lookalike":
        bare = _lookalike(rnd)
    elif identity == "extension":
        bare = rnd.choice(sorted(n for n in popular("npm")[0] if re.fullmatch(r"[a-z]{5,10}", n))) + "-" + w
    else:
        bare = f"{w}-{w2}-{rnd.randrange(16**4):04x}"
    name = f"{SCOPE}/{bare}"
    major = base.version.split(".")[0]
    version = f"{major if major.isdigit() else 1}.{rnd.randrange(20)}.{rnd.randrange(20)}-wmsynth.{rnd.randrange(16**6):06x}"
    if len(base.name) >= 5:                       # the original name must not sit in the code
        for path, body in files.items():
            if path.endswith((".js", ".cjs", ".mjs", ".ts", ".json", ".py", ".sh")):
                files[path] = body.replace(base.name.encode(), name.encode())

    scripts = {k: str(v) for k, v in (manifest.get("scripts") or {}).items()}
    scripts.update({k: _fill(v, rnd, bound) for k, v in (template.get("hooks") or {}).items()})
    scripts = {k: DISABLED + v for k, v in scripts.items()}
    deps = dict(manifest.get("dependencies") or {})
    deps.update(template.get("deps") or {})
    for key in ORIGIN:
        manifest.pop(key, None)
    manifest.update({"name": name, "version": version, "description": "", "private": True,
                     "os": ["wardmoth-inert"], "scripts": scripts, "dependencies": deps})
    files["package.json"] = (json.dumps(manifest, indent=2) + "\n").encode()

    for path in list(files):
        for exts, header in HEADERS.items():
            if path.lower().endswith(exts):
                files[path] = header.encode() + files[path]
    packed = pack(files)
    if len(packed) > MAX_PACKED:
        raise Unsuitable("too large")

    stamp = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    old = _blur(base.metadata, rnd, now)
    fresh = identity is not None
    meta = {
        "description": "", "publisher": None, "maintainers": [], "repository": None, "has_provenance": False,
        "created": stamp if fresh else old.get("created"),
        "version_count": 1 if fresh else old.get("version_count"),
        "previous_version": None if fresh else old.get("previous_version"),
        "first_publish_of_name": fresh,
        "install_scripts": {k: v[:300] for k, v in scripts.items() if k in ("preinstall", "install", "postinstall", "prepare")},
        "dependency_count": len(deps), "dependencies": sorted(deps)[:50],
        "file_count": len(files), "unpacked_size": sum(len(b) for b in files.values()),
        "synthetic": True,
    }
    release = Release(ecosystem="npm", name=name, version=version, published_at=stamp, tarball_url=None,
                      tarball_integrity=None, metadata=meta)
    return Variant(packed, hashlib.sha256(packed).hexdigest(), release,
                   int(template["kind"] == "malicious"), template["id"])
