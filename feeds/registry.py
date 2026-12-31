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
import re
import time
import xmlrpc.client
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterator, Optional
from urllib.parse import quote

import httpx

from subnet import traffic
from subnet.protocol.models import Release

from . import selection

log = logging.getLogger("wardmoth.feeds")

UA = {"User-Agent": "wardmoth-feed/0.1 (+https://github.com/ace-coderr/wardmoth)"}
NPM_CHANGES = "https://replicate.npmjs.com/registry/_changes"
NPM_REGISTRY = "https://registry.npmjs.org"
PYPI_XMLRPC = "https://pypi.org/pypi"
PYPI_JSON = "https://pypi.org/pypi"
MAX_DOC_BYTES = 8 * 1024 * 1024  # skip giant packuments; new packages are tiny
MAX_FEED_DOC_BYTES = 400 * 1024      # a feed document is dropped once this many bytes have arrived. A new package's is a few kB;
                                     # the larger ones belong to long-lived packages with hundreds of versions
NEW_PACKAGE_REVISION = 3          # a package document at revision 3 or lower has only just been created
SKIP_AHEAD_CHANGES = 2000         # further behind than this, a poll starts again from near the head


def _iso(ts: float | str) -> str:
    if isinstance(ts, str):
        return ts.replace("+00:00", "Z")
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class TooBig(Exception):
    """A document that had more than the allowed number of bytes to receive."""


EMAIL = re.compile(r"""\s*<?\(?[^\s<>,;()"']+@[^\s<>,;()"']+\.[^\s<>,;()"']+\)?>?""")


def no_email(text: Optional[str]) -> str:
    """``text`` without any email address: a name field often reads "Name <address>", and the address
    is a person's, which nothing here needs to publish."""
    return EMAIL.sub("", text or "").strip(" ,;")


def _get_json(client: httpx.Client, url: str, wire_limit: int = 1 << 40) -> Optional[dict]:
    """The JSON document at ``url``, or None if it is over ``MAX_DOC_BYTES`` decoded, or if more than
    ``wire_limit`` bytes had to be received to read it (the transfer is then stopped)."""
    with client.stream("GET", url, headers=UA, timeout=20) as r:
        if r.status_code != 200:
            return None
        size = int(r.headers.get("content-length") or 0)
        if size > MAX_DOC_BYTES or size > wire_limit:
            return None
        buf = bytearray()
        for chunk in r.iter_bytes():
            buf += chunk
            if len(buf) > MAX_DOC_BYTES:
                return None
            if r.num_bytes_downloaded > wire_limit:
                traffic.METER.count("documents_cut_off")
                raise TooBig(url)
    return json.loads(buf)


@dataclass
class NpmFeed:
    since: Optional[int] = None
    big: dict = field(default_factory=dict)      # names whose document went over the limit, and when
    workers: int = 24
    pick: Optional[object] = None      # called for a name whose document is not at a low revision; True fetches it
    sampled: set = field(default_factory=set)   # names the caller chose to fetch, not found because of a low revision
    screen: Optional[object] = None    # called with a name before its document is fetched; False leaves it out
    candidate: Optional[object] = None # called for an unscoped package a few revisions past new; True fetches its document to see if it is young
    candidates: set = field(default_factory=set)
    client: httpx.Client = field(default_factory=lambda: traffic.client(follow_redirects=False))

    def head_seq(self) -> int:
        r = self.client.get(NPM_CHANGES, params={"descending": "true", "limit": 1}, headers=UA, timeout=20)
        r.raise_for_status()
        return int(r.json()["last_seq"])

    def skip_ahead(self) -> int:
        """Start again from near the head if further behind than ``SKIP_AHEAD_CHANGES``; returns how many were skipped."""
        if self.since is None:
            return 0
        head = self.head_seq()
        behind = head - self.since
        if behind > SKIP_AHEAD_CHANGES:
            self.since = head - 100
            return behind - 100
        return 0

    def poll(self, limit: int = 200) -> Iterator[Release]:
        if self.since is None:
            self.since = self.head_seq()
        r = self.client.get(NPM_CHANGES, params={"since": self.since, "limit": limit}, headers=UA, timeout=30)
        r.raise_for_status()
        data = r.json()
        rows = data.get("results", [])
        names, self.sampled, self.candidates = [], set(), set()
        for row in rows:
            name = row["id"]
            if row.get("deleted") or name.startswith("_design/") or name in names:
                continue
            traffic.METER.count("npm_changes_seen")
            # The feed row carries the document's revision. A new package is at revision 1 or 2, so its
            # document is fetched; an update's is fetched only if the caller samples it (most never are),
            # or if it is a young unscoped package (see selection.py), whose document then decides.
            rev = _revision(row)
            if self.pick is None or rev <= NEW_PACKAGE_REVISION:
                names.append(name)
                traffic.METER.count("docs_new_revision" if self.pick else "docs_all")
            elif self.candidate is not None and selection.row_may_qualify(name, rev, NEW_PACKAGE_REVISION) and self.candidate(name):
                names.append(name)
                self.candidates.add(name)
                traffic.METER.count("docs_young_candidates")
                if self.pick(name):                  # the blind sample is of every other update, these included
                    self.sampled.add(name)
                    traffic.METER.count("docs_sampled")
            elif self.pick(name):
                names.append(name)
                self.sampled.add(name)
                traffic.METER.count("docs_sampled")
        if rows:
            self.since = max(self.since, max(int(row["seq"]) for row in rows))
        # packument fetches dominate; npm publishes several per second, so fetch in parallel
        from concurrent.futures import ThreadPoolExecutor

        if self.screen is not None and names:
            def screened(name):
                try:
                    return bool(self.screen(name))
                except Exception as exc:
                    log.debug("npm %s: %s", name, exc)
                    return False
            with ThreadPoolExecutor(self.workers) as pool:
                names = [n for n, ok in zip(names, pool.map(screened, names)) if ok]

        def safe(name):
            if time.time() - self.big.get(name, 0) < 86400:
                traffic.METER.count("docs_skipped_known_big")
                return None
            try:
                return self.latest_release(name, selection.CANDIDATE_WIRE_LIMIT if name in self.candidates else MAX_FEED_DOC_BYTES,
                                           skip_removed=True)
            except TooBig:
                self.big[name] = time.time()
                if len(self.big) > 5000:
                    self.big.pop(next(iter(self.big)))
                return None
            except Exception as exc:
                log.debug("npm %s: %s", name, exc)
                return None

        with ThreadPoolExecutor(self.workers) as pool:
            for rel in pool.map(safe, names):
                if rel:
                    if rel.name in self.candidates and rel.name not in self.sampled:
                        if not selection.qualifies(rel):
                            traffic.METER.count("young_candidates_not_young")
                            continue
                        self.sampled.add(rel.name)
                        traffic.METER.count("young_candidates_taken")
                    # an update picked at random that turns out to be a first publication is one the revision filter
                    # would have missed: this count is the check on the filter
                    if rel.name in self.sampled and rel.metadata.get("first_publish_of_name"):
                        traffic.METER.count("new_package_found_above_revision_filter")
                    yield rel
        if "last_seq" in data:
            self.since = max(self.since, int(data["last_seq"]))

    def manifest(self, name: str, tag: str = "latest") -> Optional[dict]:
        """One version's manifest, about 2 kB, where the whole package document is 200 kB on average."""
        return _get_json(self.client, f"{NPM_REGISTRY}/{npm_path(name)}/{tag}")

    def latest_release(self, name: str, wire_limit: int = 1 << 40, skip_removed: bool = False) -> Optional[Release]:
        doc = _get_json(self.client, f"{NPM_REGISTRY}/{npm_path(name)}", wire_limit)
        if not doc or "time" not in doc or "versions" not in doc:
            return None
        times = {v: t for v, t in doc["time"].items() if v in doc["versions"]}
        if not times:
            return None
        version = max(times, key=lambda v: times[v])
        why = selection.removal(doc, version) if skip_removed else None
        if why:
            traffic.METER.count("releases_skipped_" + why)
            return None
        return npm_release(doc, version)

    def scan_first_revisions(self, since: int, limit: int = 2000) -> tuple[list[str], int, int]:
        """One page of the changes feed after ``since``: the names at their first revisions, the last sequence
        number read and the number of rows. A catch-up reads these pages, not the packages."""
        r = self.client.get(NPM_CHANGES, params={"since": since, "limit": limit}, headers=UA, timeout=60)
        r.raise_for_status()
        data = r.json()
        rows = data.get("results", [])
        names = []
        for row in rows:
            name = row["id"]
            if row.get("deleted") or name.startswith("_design/") or _revision(row) > NEW_PACKAGE_REVISION:
                continue
            names.append(name)
        last = max([int(row["seq"]) for row in rows] + [int(data.get("last_seq", since))]) if rows else since
        return names, last, len(rows)

    def first_release(self, name: str, not_before: float) -> Optional[Release]:
        """The first version of a package, if it is still served, was published after ``not_before`` (a Unix time)
        and is not a package the registry has taken down."""
        doc = _get_json(self.client, f"{NPM_REGISTRY}/{npm_path(name)}", selection.CANDIDATE_WIRE_LIMIT * 4)
        if doc and selection.removal(doc, "") in ("unpublished", "holding"):
            traffic.METER.count("catch_up_skipped_" + selection.removal(doc, ""))
            return None
        if not doc or "time" not in doc or not doc.get("versions"):
            traffic.METER.count("catch_up_skipped_not_served")      # the registry answers 404: the package is gone
            return None
        times = {v: t for v, t in doc["time"].items() if v in doc["versions"]}
        if not times:
            traffic.METER.count("catch_up_skipped_not_served")
            return None
        version = min(times, key=lambda v: times[v])
        if selection.removal(doc, version):
            traffic.METER.count("catch_up_skipped_removed")
            return None
        rel = npm_release(doc, version)
        if rel is None or (selection._parse(rel.published_at) or 0) < not_before:
            traffic.METER.count("catch_up_skipped_before_window")
            return None
        return rel


def _revision(row: dict) -> int:
    try:
        return int(row["changes"][0]["rev"].split("-")[0])
    except (KeyError, IndexError, ValueError, AttributeError):
        return 1 << 30        # unknown: treat as an update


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
    pick: Optional[object] = None                # as for npm: called for an update, True fetches its documents
    sampled: set = field(default_factory=set)
    created: dict = field(default_factory=dict)  # projects created lately, from the feed's own "create" events
    client: httpx.Client = field(default_factory=lambda: traffic.client(follow_redirects=False))

    def _rpc(self):
        return xmlrpc.client.ServerProxy(PYPI_XMLRPC, use_builtin_types=True)

    def skip_ahead(self, threshold: int = 2000) -> int:
        if self.since is None:
            return 0
        behind = int(self._rpc().changelog_last_serial()) - self.since
        if behind > threshold:
            self.since += behind - 100
            return behind - 100
        return 0

    def poll(self, limit: int = 500) -> Iterator[Release]:
        rpc = self._rpc()
        if self.since is None:
            self.since = int(rpc.changelog_last_serial())
            return
        events = rpc.changelog_since_serial(self.since)
        seen: set[tuple[str, str]] = set()
        fresh: set[tuple[str, str]] = set()
        self.sampled = set()
        for name, version, ts, action, serial in events[:limit]:
            self.since = max(self.since, int(serial))
            if action == "create":
                self.created[name] = int(serial)
                if len(self.created) > 5000:
                    self.created.pop(next(iter(self.created)))
            if action != "new release" or not version or (name, version) in seen:
                continue
            seen.add((name, version))
            traffic.METER.count("pypi_changes_seen")
            # a new project announces itself; an update's documents are fetched only if the caller samples it
            first = self.created.pop(name, None) is not None      # a project's creation is used up by its first release
            if self.pick is not None and not first:
                if not self.pick(name):
                    continue
                self.sampled.add(name)
                traffic.METER.count("pypi_docs_sampled")
            else:
                traffic.METER.count("pypi_docs_new" if self.pick else "pypi_docs_all")
            if first:
                fresh.add((name, version))
            rel = self.release(name, version, fresh=(name, version) in fresh)
            if rel:
                yield rel

    def release(self, name: str, version: str, attempts: int = 3, fresh: bool = False) -> Optional[Release]:
        # Files are attached a moment after the "new release" event; retry briefly.
        for i in range(attempts):
            doc = _get_json(self.client, f"{PYPI_JSON}/{quote(name)}/{quote(version)}/json")
            if doc and doc.get("urls"):
                rel = pypi_release(doc)
                if rel:
                    if fresh:        # the feed announced the project this poll: this is its first release
                        rel.metadata.update(pypi_history({}, version, rel.published_at))
                    else:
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
        "author": no_email(info.get("author"))[:120],
        "author_email_domain": (info.get("author_email") or "").split("@")[-1].strip(" >\"')")[:80] or None,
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
