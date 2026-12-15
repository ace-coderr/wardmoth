"""OSV malicious-package advisories (MAL- IDs) as delayed ground truth.

Sync is incremental: the OSV bulk export publishes, per ecosystem, a
``modified_id.csv`` (newest first: ``<modified RFC3339>,<ID>``). We read rows
newer than our cursor, fetch only the ``MAL-`` records, and index every
affected (ecosystem, name, version) with the advisory's ``published`` time,
which is the label timestamp a prediction has to beat.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Optional

import httpx

from subnet import traffic

log = logging.getLogger("wardmoth.groundtruth")

OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
OSV_API = "https://api.osv.dev/v1/query"
ECOSYSTEMS = ("npm", "PyPI")
UA = {"User-Agent": "wardmoth-groundtruth/0.1 (+https://github.com/ace-coderr/wardmoth)"}


def parse_ts(s: str) -> datetime:
    s = s.strip().replace("Z", "+00:00")
    if "." in s:  # trim nanoseconds to microseconds
        head, frac = s.split(".", 1)
        tz = ""
        for sep in ("+", "-"):
            if sep in frac:
                frac, tz = frac.split(sep, 1)
                tz = sep + tz
                break
        s = f"{head}.{frac[:6]}{tz}"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def to_ns(dt: datetime) -> int:
    return int(dt.timestamp() * 1e9)


@dataclass(frozen=True)
class Advisory:
    id: str
    ecosystem: str
    name: str
    versions: Optional[list[str]]  # None means every version
    published_ns: int
    modified_ns: int
    withdrawn: bool
    summary: str
    artifact_sha256: list[str]


def parse_advisory(doc: dict) -> list[Advisory]:
    out = []
    origins = (doc.get("database_specific") or {}).get("malicious-packages-origins") or []
    shas = sorted({o["sha256"] for o in origins if o.get("sha256")})
    for aff in doc.get("affected") or []:
        pkg = aff.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if eco not in ECOSYSTEMS or not name:
            continue
        versions = aff.get("versions")
        all_versions = False
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("introduced") == "0":
                    all_versions = True
        out.append(Advisory(
            id=doc["id"], ecosystem=eco, name=normalise(eco, name),
            versions=None if (all_versions or not versions) else list(versions),
            published_ns=to_ns(parse_ts(doc["published"])),
            modified_ns=to_ns(parse_ts(doc.get("modified") or doc["published"])),
            withdrawn=bool(doc.get("withdrawn")), summary=(doc.get("summary") or "")[:200],
            artifact_sha256=shas,
        ))
    return out


def normalise(eco: str, name: str) -> str:
    """PyPI names compare case-insensitively with -_. folded (PEP 503)."""
    if eco == "PyPI":
        import re
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


class AdvisoryStore:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._lock = threading.Lock()
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript("""
        CREATE TABLE IF NOT EXISTS advisory (
            id TEXT, ecosystem TEXT, name TEXT, versions TEXT, published_ns INTEGER,
            modified_ns INTEGER, withdrawn INTEGER, summary TEXT, artifact_sha256 TEXT,
            PRIMARY KEY (id, ecosystem, name));
        CREATE INDEX IF NOT EXISTS advisory_pkg ON advisory(ecosystem, name);
        CREATE TABLE IF NOT EXISTS cursor (ecosystem TEXT PRIMARY KEY, modified_ns INTEGER);
        """)

    def upsert(self, advs: Iterable[Advisory]) -> int:
        n = 0
        with self._lock:
            for a in advs:
                self._db.execute(
                    "INSERT OR REPLACE INTO advisory VALUES (?,?,?,?,?,?,?,?,?)",
                    (a.id, a.ecosystem, a.name, json.dumps(a.versions), a.published_ns, a.modified_ns,
                     int(a.withdrawn), a.summary, json.dumps(a.artifact_sha256)))
                n += 1
        return n

    def cursor(self, eco: str) -> Optional[int]:
        row = self._db.execute("SELECT modified_ns FROM cursor WHERE ecosystem=?", (eco,)).fetchone()
        return row[0] if row else None

    def set_cursor(self, eco: str, ns: int) -> None:
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO cursor VALUES (?,?)", (eco, ns))

    def lookup(self, eco: str, name: str, version: str) -> list[Advisory]:
        rows = self._db.execute(
            "SELECT id, ecosystem, name, versions, published_ns, modified_ns, withdrawn, summary, artifact_sha256 "
            "FROM advisory WHERE ecosystem=? AND name=?", (eco, normalise(eco, name))).fetchall()
        out = []
        for r in rows:
            versions = json.loads(r[3])
            if r[6]:
                continue
            if versions is None or version in versions:
                out.append(Advisory(r[0], r[1], r[2], versions, r[4], r[5], bool(r[6]), r[7], json.loads(r[8])))
        return out

    def count(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM advisory").fetchone()[0]


FIRST_RANGE = 32 * 1024     # the list is newest first, so the first 32 KB almost always reaches the last cursor


def modified_rows(client: httpx.Client, eco: str, cur: int, etag: Optional[str]) -> tuple[Optional[list[tuple[int, str]]], Optional[str]]:
    """Rows of ``modified_id.csv`` newer than ``cur``, newest first (``None`` if the list has not changed), and its ETag.

    The whole list is about 9 MB for npm, so this asks for its first 32 KB with the last ETag, and asks for
    four times as much only if that did not reach a row at or before ``cur``."""
    url = f"{OSV_BUCKET}/{eco}/modified_id.csv"
    size = FIRST_RANGE
    while True:
        headers = {**UA, "Range": f"bytes=0-{size - 1}"}
        if size == FIRST_RANGE and etag:
            headers["If-None-Match"] = etag
        r = client.get(url, headers=headers)
        if r.status_code == 304:
            return None, etag
        r.raise_for_status()
        total = r.headers.get("content-range", "").rpartition("/")[2]
        lines = r.text.splitlines()
        partial = r.status_code == 206 and total.isdigit() and len(r.content) < int(total)
        if partial:
            lines = lines[:-1]            # the last line is cut off
        rows, reached = [], not partial
        for row in csv.reader(lines):
            if len(row) != 2:
                continue
            ns = to_ns(parse_ts(row[0]))
            if ns <= cur:
                reached = True
                break
            rows.append((ns, row[1]))
        if reached:
            return rows, r.headers.get("etag") if size == FIRST_RANGE else None
        size *= 4


def sync(store: AdvisoryStore, client: Optional[httpx.Client] = None, *, lookback_hours: float = 48,
         max_fetch: int = 5000) -> dict[str, int]:
    """Pull MAL- advisories modified since the last cursor (or a lookback window)."""
    client = client or traffic.client(timeout=60)
    stats = {}
    etags = store.__dict__.setdefault("etags", {})
    for eco in ECOSYSTEMS:
        cur = store.cursor(eco)
        if cur is None:
            cur = to_ns(datetime.now(timezone.utc) - timedelta(hours=lookback_hours))
        rows, etag = modified_rows(client, eco, cur, etags.get(eco))
        if rows is None:
            stats[eco] = 0
            continue
        newest, fetched = cur, 0
        for ns, vid in rows:
            newest = max(newest, ns)
            if not vid.startswith("MAL-") or fetched >= max_fetch:
                continue
            d = client.get(f"{OSV_BUCKET}/{eco}/{vid}.json", headers=UA)
            if d.status_code == 404:
                continue
            d.raise_for_status()   # a failed fetch must not move the cursor past the advisory
            store.upsert(parse_advisory(d.json()))
            fetched += 1
        store.set_cursor(eco, newest)
        etags[eco] = etag          # only now: a failed fetch above must be tried again, not answered "unchanged"
        stats[eco] = fetched
        log.info("osv sync %s: %d MAL advisories", eco, fetched)
    return stats


def query_api(eco: str, name: str, version: str, client: Optional[httpx.Client] = None) -> list[Advisory]:
    """Point lookup against api.osv.dev (fallback when the local index lags)."""
    client = client or traffic.client(timeout=30)
    r = client.post(OSV_API, json={"package": {"name": name, "ecosystem": eco}, "version": version}, headers=UA)
    r.raise_for_status()
    out = []
    for v in r.json().get("vulns", []):
        if v.get("id", "").startswith("MAL-"):
            out.extend(parse_advisory(v))
    return out
