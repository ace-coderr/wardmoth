"""Hostile-package downloader and extractor. Static analysis only.

Every package is treated as malware:

* only HTTPS from registry file hosts, no redirects to anywhere else;
* streamed with a hard byte cap and a timeout, then checked against the
  registry's integrity hash (npm sha512/sha1, PyPI sha256);
* extracted into a fresh private temp dir, member by member, refusing
  absolute paths, ``..``, drive letters, backslash tricks, symlinks,
  hardlinks, devices and FIFOs;
* hard caps on file count, per-file size, total unpacked size and
  compression ratio (zip/tar bombs stop early, mid-stream);
* extracted files get mode 0600 (never executable); nothing is ever
  installed, imported or run, and the dir is deleted after analysis.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import lzma
import os
import shutil
import stat
import tarfile
import tempfile
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterator, Optional
from urllib.parse import urlparse

import httpx

from subnet import traffic

ALLOWED_HOSTS = {"registry.npmjs.org", "files.pythonhosted.org"}


@dataclass(frozen=True)
class Caps:
    max_download: int = 25 * 1024 * 1024
    max_files: int = 4000
    max_file_size: int = 8 * 1024 * 1024
    max_total: int = 120 * 1024 * 1024
    max_ratio: float = 200.0
    timeout_s: float = 30.0


DEFAULT_CAPS = Caps()


class UnsafeArchive(Exception):
    pass


@dataclass
class Extracted:
    root: Path
    files: list[str] = field(default_factory=list)
    total_bytes: int = 0
    skipped: list[str] = field(default_factory=list)
    archive_sha256: str = ""
    archive_bytes: int = 0


def fetch(url: str, integrity: Optional[str], caps: Caps = DEFAULT_CAPS,
          client: Optional[httpx.Client] = None) -> bytes:
    u = urlparse(url)
    if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS or u.username or u.password or (u.port not in (None, 443)):
        raise UnsafeArchive(f"refusing download from {u.hostname!r}")
    own = client is None
    client = client or traffic.client(follow_redirects=False)
    try:
        with client.stream("GET", url, timeout=caps.timeout_s,
                           headers={"User-Agent": "wardmoth-static-analysis/0.1"}) as r:
            if r.status_code != 200:
                raise UnsafeArchive(f"HTTP {r.status_code}")
            declared = int(r.headers.get("content-length") or 0)
            if declared > caps.max_download:
                raise UnsafeArchive("archive too large")
            buf = bytearray()
            for chunk in r.iter_bytes():
                buf += chunk
                if len(buf) > caps.max_download:
                    raise UnsafeArchive("archive too large")
    finally:
        if own:
            client.close()
    data = bytes(buf)
    check_integrity(data, integrity)
    return data


def fetch_artifact(url: str, sha256: str, caps: Caps = DEFAULT_CAPS, client: Optional[httpx.Client] = None) -> bytes:
    """A synthetic artifact from the validator that challenged us: plain HTTP to its own address,
    no redirects, a small cap, and the hash the signed challenge names."""
    own = client is None
    client = client or traffic.client(follow_redirects=False)
    try:
        with client.stream("GET", url, timeout=caps.timeout_s) as r:
            if r.status_code != 200:
                raise UnsafeArchive(f"HTTP {r.status_code}")
            buf = bytearray()
            for chunk in r.iter_bytes():
                buf += chunk
                if len(buf) > min(caps.max_download, 2 * 1024 * 1024):
                    raise UnsafeArchive("artifact too large")
    finally:
        if own:
            client.close()
    check_integrity(bytes(buf), "sha256:" + sha256)
    return bytes(buf)


def check_integrity(data: bytes, integrity: Optional[str]) -> None:
    if not integrity:
        raise UnsafeArchive("no integrity hash from registry")
    if integrity.startswith("sha256:"):
        ok = hashlib.sha256(data).hexdigest() == integrity.split(":", 1)[1].lower()
    elif integrity.startswith(("sha512-", "sha384-", "sha256-", "sha1-")):
        algo, b64 = integrity.split("-", 1)
        ok = base64.b64encode(hashlib.new(algo, data).digest()).decode() == b64.split()[0]
    else:
        raise UnsafeArchive(f"unknown integrity format {integrity[:16]}")
    if not ok:
        raise UnsafeArchive("integrity mismatch")


def safe_member_path(name: str) -> Optional[PurePosixPath]:
    """Normalise an archive member name, or None if it must be refused."""
    if not name or "\x00" in name:
        return None
    n = name.replace("\\", "/")
    if n.startswith("/") or (len(n) > 1 and n[1] == ":"):
        return None
    parts = [p for p in PurePosixPath(n).parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    if any(len(p) > 255 for p in parts) or len(parts) > 40:
        return None
    return PurePosixPath(*parts)


def _write_member(root: Path, rel: PurePosixPath, src, size_hint: int, caps: Caps, out: Extracted) -> None:
    dest = root.joinpath(*rel.parts)
    resolved_root = root.resolve()
    if resolved_root not in dest.resolve().parents:
        raise UnsafeArchive(f"path escapes root: {rel}")
    if size_hint > caps.max_file_size:
        out.skipped.append(f"{rel} (too large)")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() or dest.is_symlink():
        out.skipped.append(f"{rel} (duplicate)")
        return
    written = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(dest, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            written += len(chunk)
            if written > caps.max_file_size:
                raise UnsafeArchive(f"member grew past cap: {rel}")
            out.total_bytes += len(chunk)
            if out.total_bytes > caps.max_total:
                raise UnsafeArchive("total unpacked size cap reached")
            if out.archive_bytes and out.total_bytes > caps.max_ratio * out.archive_bytes:
                raise UnsafeArchive("compression ratio cap reached (bomb?)")
            fh.write(chunk)
    out.files.append(str(rel))


# what a broken or crafted archive can raise from inside the standard library; every caller
# handles one refusal, UnsafeArchive, so none of these may escape
MALFORMED = (zipfile.BadZipFile, zipfile.LargeZipFile, tarfile.TarError, gzip.BadGzipFile, zlib.error, lzma.LZMAError,
             EOFError, NotImplementedError, RuntimeError, ValueError, FileExistsError, NotADirectoryError, IsADirectoryError)


def extract(data: bytes, root: Path, caps: Caps = DEFAULT_CAPS) -> Extracted:
    try:
        return _extract(data, root, caps)
    except MALFORMED as exc:
        raise UnsafeArchive(f"malformed archive: {type(exc).__name__}: {str(exc)[:120]}") from exc


def _extract(data: bytes, root: Path, caps: Caps) -> Extracted:
    out = Extracted(root=root, archive_sha256=hashlib.sha256(data).hexdigest(), archive_bytes=len(data))
    bio = io.BytesIO(data)
    if zipfile.is_zipfile(bio):
        bio.seek(0)
        with zipfile.ZipFile(bio) as zf:
            infos = zf.infolist()
            if len(infos) > caps.max_files:
                raise UnsafeArchive("too many files")
            for zi in infos:
                mode = (zi.external_attr >> 16) & 0o170000
                if zi.is_dir():
                    continue
                if mode and not stat.S_ISREG(mode):
                    out.skipped.append(f"{zi.filename} (not a regular file)")
                    continue
                rel = safe_member_path(zi.filename)
                if rel is None:
                    out.skipped.append(f"{zi.filename!r} (unsafe path)")
                    continue
                if zi.compress_size and zi.file_size / max(zi.compress_size, 1) > caps.max_ratio * 5:
                    raise UnsafeArchive("member compression ratio too high")
                with zf.open(zi) as src:
                    _write_member(root, rel, src, zi.file_size, caps, out)
        return out
    bio.seek(0)
    try:
        tf = tarfile.open(fileobj=bio, mode="r:*")
    except tarfile.TarError as exc:
        raise UnsafeArchive(f"not a tar or zip archive: {exc}") from exc
    with tf:
        count = 0
        for ti in tf:  # streaming: never calls getmembers() on a hostile archive
            count += 1
            if count > caps.max_files:
                raise UnsafeArchive("too many files")
            if ti.isdir():
                continue
            if not ti.isreg():
                out.skipped.append(f"{ti.name} (link or special file)")
                continue
            rel = safe_member_path(ti.name)
            if rel is None:
                out.skipped.append(f"{ti.name!r} (unsafe path)")
                continue
            src = tf.extractfile(ti)
            if src is None:
                continue
            _write_member(root, rel, src, ti.size, caps, out)
    return out


def quarantine_dir() -> Path:
    base = Path(os.environ.get("WARDMOTH_HOME", Path.home() / ".wardmoth")) / "quarantine"
    base.mkdir(parents=True, exist_ok=True)
    os.chmod(base, 0o700)
    return base


@contextmanager
def unpacked(data: bytes, caps: Caps = DEFAULT_CAPS) -> Iterator[Extracted]:
    root = Path(tempfile.mkdtemp(prefix="pkg-", dir=quarantine_dir()))
    os.chmod(root, 0o700)
    try:
        yield extract(data, root, caps)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def iter_text_files(ex: Extracted, exts: tuple[str, ...], max_bytes: int = 2 * 1024 * 1024) -> Iterator[tuple[str, str]]:
    for rel in ex.files:
        if not rel.lower().endswith(exts):
            continue
        p = ex.root / rel
        try:
            if p.is_symlink() or p.stat().st_size > max_bytes:
                continue
            with open(p, "rb") as fh:
                raw = fh.read(max_bytes)
        except OSError:
            continue
        yield rel, raw.decode("utf-8", errors="replace")
