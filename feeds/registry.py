"""Live new-release streams for npm and PyPI.

Verified working on 2026-12-11 (see docs/FEEDS.md):

* npm: CouchDB-style changes feed at https://replicate.npmjs.com/registry/_changes
  (``since=<seq>``), then the package document from https://registry.npmjs.org/<name>
  to find the version that was just published, its tarball, integrity and metadata.
* PyPI: XML-RPC ``changelog_since_serial(serial)`` at https://pypi.org/pypi (gap-free,
  ordered by serial), then https://pypi.org/pypi/<name>/<version>/json for files.

Both readers are cursor-based, so a restarted validator continues where it stopped.
"""
from __future__ import annotations

import json
import logging
import time
import xmlrpc.client
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterator, Optional
from urllib.parse import quote

import httpx

from subnet.protocol.models import Release

log = logging.getLogger("wardmoth.feeds")

UA = {"User-Agent": "wardmoth-feed/0.1 (+https://github.com/ace-coderr/wardmoth)"}
NPM_CHANGES = "https://replicate.npmjs.com/registry/_changes"
NPM_REGISTRY = "https://registry.npmjs.org"
PYPI_XMLRPC = "https://pypi.org/pypi"
PYPI_JSON = "https://pypi.org/pypi"
MAX_DOC_BYTES = 8 * 1024 * 1024  # skip giant packuments; new packages are tiny


def _iso(ts: float | str) -> str:
    if isinstance(ts, str):
        return ts.replace("+00:00", "Z")
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _get_json(client: httpx.Client, url: str) -> Optional[dict]:
    with client.stream("GET", url, headers=UA, timeout=20) as r:
        if r.status_code != 200:
            return None
        size = int(r.headers.get("content-length") or 0)
        if size > MAX_DOC_BYTES:
            return None
        buf = bytearray()
        for chunk in r.iter_bytes():
            buf += chunk
            if len(buf) > MAX_DOC_BYTES:
                return None
    return json.loads(buf)


@dataclass
class NpmFeed:
    since: Optional[int] = None
    workers: int = 24
    client: httpx.Client = field(default_factory=lambda: httpx.Client(follow_redirects=False))

    def head_seq(self) -> int:
        r = self.client.get(NPM_CHANGES, params={"descending": "true", "limit": 1}, headers=UA, timeout=20)
        r.raise_for_status()
        return int(r.json()["last_seq"])

    def poll(self, limit: int = 200) -> Iterator[Release]:
        if self.since is None:
            self.since = self.head_seq()
        r = self.client.get(NPM_CHANGES, params={"since": self.since, "limit": limit}, headers=UA, timeout=30)
        r.raise_for_status()
        data = r.json()
        rows = data.get("results", [])
        names = list(dict.fromkeys(row["id"] for row in rows
                                   if not row.get("deleted") and not row["id"].startswith("_design/")))
        if rows:
            self.since = max(self.since, max(int(row["seq"]) for row in rows))
        # packument fetches dominate; npm publishes several per second, so fetch in parallel
        from concurrent.futures import ThreadPoolExecutor

        def safe(name):
            try:
                return self.latest_release(name)
            except Exception as exc:
                log.debug("npm %s: %s", name, exc)
                return None

        with ThreadPoolExecutor(self.workers) as pool:
            for rel in pool.map(safe, names):
                if rel:
                    yield rel
        if "last_seq" in data:
            self.since = max(self.since, int(data["last_seq"]))

    def latest_release(self, name: str) -> Optional[Release]:
        doc = _get_json(self.client, f"{NPM_REGISTRY}/{npm_path(name)}")
        if not doc or "time" not in doc or "versions" not in doc:
            return None
        times = {v: t for v, t in doc["time"].items() if v in doc["versions"]}
        if not times:
            return None
        version = max(times, key=lambda v: times[v])
        return npm_release(doc, version)


def npm_path(name: str) -> str:
    """Registry path for a (possibly scoped) name: @scope/pkg -> @scope%2Fpkg."""
    return quote(name, safe="@").replace("/", "%2F")


def npm_release(doc: dict, version: str) -> Optional[Release]:
    m = doc["versions"].get(version)
    if not m or "dist" not in m:
        return None
    dist = m["dist"]
    times = doc.get("time", {})
    # Point-in-time history: only versions published before this one, so a
    # feature never depends on what happened after the release.
    mine = times.get(version) or ""
    before = sorted(t for v, t in times.items() if v in doc.get("versions", {}) and t < mine)
    scripts = m.get("scripts") or {}
    meta = {
        "description": (m.get("description") or "")[:300],
        "created": before[0] if before else mine,
        "version_count": len(before) + 1,
        "previous_version": _previous(doc, version),
        "publisher": (m.get("_npmUser") or {}).get("name"),
        "maintainers": [x.get("name") for x in (m.get("maintainers") or [])][:20],
        "install_scripts": {k: str(v)[:300] for k, v in scripts.items()
                            if k in ("preinstall", "install", "postinstall", "prepare")},
        "dependency_count": len(m.get("dependencies") or {}),
        "dependencies": sorted((m.get("dependencies") or {}).keys())[:50],
        "repository": _repo(m.get("repository") or doc.get("repository")),
        "has_provenance": bool(dist.get("attestations")),
        "file_count": dist.get("fileCount"),
        "unpacked_size": dist.get("unpackedSize"),
        "first_publish_of_name": not before,
    }
    return Release(ecosystem="npm", name=doc["name"], version=version,
                   published_at=_iso(times.get(version, "")),
                   tarball_url=dist["tarball"], tarball_integrity=dist.get("integrity"),
                   metadata=meta)


def _previous(doc: dict, version: str) -> Optional[str]:
    times = sorted(((t, v) for v, t in doc.get("time", {}).items() if v in doc.get("versions", {})))
    vs = [v for _, v in times]
    i = vs.index(version) if version in vs else -1
    return vs[i - 1] if i > 0 else None


def _repo(r) -> Optional[str]:
    if isinstance(r, dict):
        r = r.get("url")
    return str(r)[:200] if r else None


@dataclass
class PypiFeed:
    since: Optional[int] = None
    client: httpx.Client = field(default_factory=lambda: httpx.Client(follow_redirects=False))

    def _rpc(self):
        return xmlrpc.client.ServerProxy(PYPI_XMLRPC, use_builtin_types=True)

    def poll(self, limit: int = 500) -> Iterator[Release]:
        rpc = self._rpc()
        if self.since is None:
            self.since = int(rpc.changelog_last_serial())
            return
        events = rpc.changelog_since_serial(self.since)
        seen: set[tuple[str, str]] = set()
        for name, version, ts, action, serial in events[:limit]:
            self.since = max(self.since, int(serial))
            if action != "new release" or not version or (name, version) in seen:
                continue
            seen.add((name, version))
            rel = self.release(name, version)
            if rel:
                yield rel

    def release(self, name: str, version: str, attempts: int = 3) -> Optional[Release]:
        # Files are attached a moment after the "new release" event; retry briefly.
        for i in range(attempts):
            doc = _get_json(self.client, f"{PYPI_JSON}/{quote(name)}/{quote(version)}/json")
            if doc and doc.get("urls"):
                rel = pypi_release(doc)
                if rel:
                    rel.metadata.update(pypi_history(pypi_project_meta(self.client, name), version, rel.published_at))
                return rel
            time.sleep(2 * (i + 1))
        return None


def pypi_release(doc: dict) -> Optional[Release]:
    info = doc["info"]
    files = doc.get("urls") or []
    sdist = next((f for f in files if f.get("packagetype") == "sdist"), None)
    wheel = next((f for f in files if f.get("packagetype") == "bdist_wheel"), None)
    pick = sdist or wheel
    if not pick:
        return None
    meta = {
        "description": (info.get("summary") or "")[:300],
        "author": (info.get("author") or "")[:120],
        "author_email_domain": (info.get("author_email") or "").split("@")[-1][:80] or None,
        "home_page": (info.get("home_page") or "")[:200] or None,
        "project_urls": {k: str(v)[:200] for k, v in list((info.get("project_urls") or {}).items())[:10]},
        "requires_dist": (info.get("requires_dist") or [])[:50],
        "file_kind": pick.get("packagetype"),
        "file_name": pick.get("filename"),
        "file_size": pick.get("size"),
        "has_sdist": sdist is not None,
        "has_wheel": wheel is not None,
        "yanked": bool(info.get("yanked")),
    }
    return Release(ecosystem="PyPI", name=info["name"], version=info["version"],
                   published_at=_iso(pick.get("upload_time_iso_8601") or ""),
                   tarball_url=pick["url"], tarball_integrity=f"sha256:{pick['digests']['sha256']}",
                   metadata=meta)


def pypi_project_meta(client: httpx.Client, name: str) -> dict:
    """Project-level history used as features: age, release count."""
    doc = _get_json(client, f"{PYPI_JSON}/{quote(name)}/json")
    if not doc:
        return {}
    first = {}
    for v, files in (doc.get("releases") or {}).items():
        ts = sorted(f["upload_time_iso_8601"] for f in files if f.get("upload_time_iso_8601"))
        if ts:
            first[v] = ts[0]
    return {"first_upload": first}


def pypi_history(proj: dict, version: str, published_at: str) -> dict:
    """Point-in-time project history for one release (nothing after it counts)."""
    first = proj.get("first_upload") or {}
    mine = first.get(version) or published_at or ""
    before = sorted((t, v) for v, t in first.items() if v != version and t < mine)
    return {
        "release_count": len(before) + 1,
        "created": before[0][0] if before else mine,
        "previous_version": before[-1][1] if before else None,
        "first_publish_of_name": not before,
    }
