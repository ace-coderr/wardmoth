"""Turn real npm releases into a synthetic variant that cannot run.

The validator builds *chimeras* (``chimera``): modules from several unrelated releases spliced
into one new package, then refactored, so that no release on the registry is its original.
``mutate`` builds from a single release, as the testnet did until 2026-12-14; it is kept so the
diff attack on it stays measurable. Both classes go through exactly the same pipeline, so nothing
but the template tells them apart:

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
from subnet.synthetic.refactor import refactor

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
MODULE_BYTES = (20, 40 * 1024)          # size of a source file that can be spliced into a chimera
NOT_MODULES = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|examples?|node_modules|fixtures?)/|\.(?:min|test|spec)\.", re.I)
DIRS = ("lib", "src", "dist", "utils", "core")
SCRIPTS_JS = (".js", ".cjs", ".mjs")


class Unsuitable(Exception):
    """This base release cannot be turned into a variant; take another."""


def suitable_base(rel: Release) -> bool:
    """An established, small npm release: the least likely to be malicious already."""
    m = rel.metadata
    return (rel.ecosystem == "npm" and bool(rel.tarball_url) and not m.get("first_publish_of_name")
            and (m.get("version_count") or 0) >= 3 and (m.get("file_count") or 0) <= MAX_FILES
            and 0 < (m.get("unpacked_size") or 0) <= 600 * 1024)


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


def _manifest(files: dict[str, bytes]) -> dict:
    try:
        manifest = json.loads(files["package.json"].decode("utf-8"))
        assert isinstance(manifest, dict)
    except (ValueError, AssertionError) as exc:
        raise Unsuitable("package.json is not an object") from exc
    return manifest


def _bound(rnd: random.Random) -> dict:
    w, w2 = rnd.sample(WORDS, 2)
    return {"w": w, "w2": w2, "v": "_" + rnd.choice(WORDS) + rnd.choice(("Data", "Info", "Ref", "Value", "Ctx")),
            "n": str(rnd.randrange(1, 255))}


def mutate(base: Release, data: bytes, template: dict, rnd: random.Random, *, now: datetime | None = None) -> Variant:
    """A variant of one release (the generator before chimeras)."""
    files = read_base(data)
    manifest = _manifest(files)
    return _assemble(files, manifest, template, rnd, _entry(files, manifest), [base.name], base, now, refactored=False)


def chimera(parts: list[tuple[Release, bytes]], template: dict, rnd: random.Random, *,
            now: datetime | None = None) -> Variant:
    """A new package spliced from modules of several unrelated releases, then refactored."""
    if len({r.name for r, _ in parts}) < 2:
        raise Unsuitable("a chimera needs at least two different releases")
    files: dict[str, bytes] = {}
    deps: dict[str, str] = {}
    taken: set[str] = set()
    for _, data in parts:
        source = read_base(data)
        modules = sorted(f for f, body in source.items() if f.endswith(SCRIPTS_JS) and not NOT_MODULES.search(f)
                         and MODULE_BYTES[0] <= len(body) <= MODULE_BYTES[1])
        if not modules:
            raise Unsuitable("a source has no module to splice")
        for path in rnd.sample(modules, min(len(modules), rnd.randint(1, 4))):
            suffix = path[path.rindex("."):]
            for _ in range(50):
                new = f"{rnd.choice(DIRS)}/{rnd.choice(WORDS)}-{rnd.choice(WORDS)}{suffix}"
                if new not in taken:
                    break
            taken.add(new)
            # the first module becomes the entry point, so added code and relative requires start at the root
            files["index.js" if not files else new] = source[path]
        declared = _manifest(source).get("dependencies")
        deps.update({k: v for k, v in (declared if isinstance(declared, dict) else {}).items() if isinstance(v, str)})
    names = sorted(deps)
    keep = rnd.sample(names, min(len(names), rnd.randint((len(names) + 1) // 2, len(names)) if names else 0))
    manifest = {"main": "index.js", "dependencies": {k: deps[k] for k in sorted(keep[:20])}, "license": "MIT"}
    files["package.json"] = b"{}"
    return _assemble(files, manifest, template, rnd, "index.js", [r.name for r, _ in parts], parts[0][0], now,
                     refactored=True)


def _assemble(files: dict[str, bytes], manifest: dict, template: dict, rnd: random.Random, entry: str,
              originals: list[str], base: Release, now: datetime | None, *, refactored: bool) -> Variant:
    now = now or datetime.now(timezone.utc)
    bound = _bound(rnd)
    w = bound["w"]
    w2 = bound["w2"]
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
    for original in originals:                    # no source's name may sit in the code
        if len(original) >= 5:
            for path, content in files.items():
                if path.endswith((".js", ".cjs", ".mjs", ".ts", ".json", ".py", ".sh")):
                    files[path] = content.replace(original.encode(), name.encode())
    if refactored:                                # base code and added code alike
        for path in list(files):
            if path.endswith(SCRIPTS_JS):
                files[path] = refactor(files[path], rnd)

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
