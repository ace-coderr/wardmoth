"""Build the detector's training set from real, labelled registry releases.

Positives: releases named in OSV ``MAL-`` advisories (OpenSSF malicious-packages)
whose artifact is still on the registry. Read newest-first from the OSV
export, so the set reflects what is being published now.

Negatives: releases published 10-60 days ago, taken from the registries'
own change feeds, with no OSV advisory and no npm security takedown. They
are older than the 7-day maturity window, so by Wardmoth's own label rule
they are benign. Unreported malware among them is label noise we accept and
state.

Every artifact goes through feeds.download (host allow-list, integrity check,
size/count caps, safe extraction into quarantine) and is deleted right after
feature extraction. Only features and short evidence strings are stored.

Usage: python scripts/build_training_set.py --npm-pos 700 --pypi-pos 150 --npm-neg 1400 --pypi-neg 700
Output: $WARDMOTH_HOME/train/dataset.jsonl (resumable)
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import random
import re
import sys
import threading
import time
import xmlrpc.client
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from feeds.registry import NPM_CHANGES, NPM_REGISTRY, UA, PypiFeed, npm_path, npm_release
from groundtruth.labeler import SECURITY_HOLDING
from groundtruth.osv import OSV_BUCKET, parse_advisory, query_api
from subnet.miner.analyze import analyse

HOME = Path(os.environ.get("WARDMOTH_HOME", Path.home() / ".wardmoth"))
OUT = HOME / "train" / "dataset.jsonl"
LOCK = threading.Lock()
NOW = datetime.now(timezone.utc)


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def load_done() -> set[str]:
    if not OUT.exists():
        return set()
    return {json.loads(line)["key"] for line in OUT.read_text().splitlines() if line.strip()}


def write(row: dict) -> None:
    with LOCK, OUT.open("a") as fh:
        fh.write(json.dumps(row) + "\n")


def record(rel, label: int, source: str, extra: dict, client) -> dict:
    a = analyse(rel, client)
    row = {"key": rel.key(), "ecosystem": rel.ecosystem, "name": rel.name, "version": rel.version,
           "published_at": rel.published_at, "label": label, "source": source,
           "features": a.features, "hits": [list(h) for h in a.hits[:12]], "error": a.error,
           "squat_target": a.squat_target, **extra}
    write(row)
    return row


def npm_live(client, name, version):
    r = client.get(f"{NPM_REGISTRY}/{npm_path(name)}", headers=UA)
    if r.status_code != 200 or len(r.content) > 8 * 1024 * 1024:
        return None
    doc = r.json()
    if version not in (doc.get("versions") or {}) or version == SECURITY_HOLDING:
        return None
    return npm_release(doc, version)


FAMILY_CAP = 12   # at most this many positives per name family (campaigns publish hundreds of clones)
FAMILIES: dict[str, int] = {}


def family(name: str) -> str:
    bare = name.split("/", 1)[-1].lower()
    toks = [t for t in re.split(r"[-_.]+", bare) if t and not t.isdigit()]
    return max(toks, key=len) if toks else bare


def positives(eco: str, want: int, client, pool, done: set[str], max_scan: int = 8000) -> None:
    rows = list(csv.reader(io.StringIO(client.get(f"{OSV_BUCKET}/{eco}/modified_id.csv", headers=UA).text)))
    ids = [r[1] for r in rows if len(r) == 2 and r[1].startswith("MAL-")]
    have = sum(1 for k in done if k.startswith(f"{eco}:") and k in POS_KEYS)
    pypi = PypiFeed(since=0, client=client)
    got = [have]

    def one(vid):
        if got[0] >= want:
            return
        try:
            d = client.get(f"{OSV_BUCKET}/{eco}/{vid}.json", headers=UA)
            if d.status_code != 200:
                return
            for adv in parse_advisory(d.json()):
                for v in (adv.versions or [])[-1:]:   # one version per advisory: avoid near-duplicates
                    key = f"{eco}:{adv.name}@{v}"
                    fam = family(adv.name)
                    if key in done or FAMILIES.get(fam, 0) >= FAMILY_CAP:
                        return
                    rel = npm_live(client, adv.name, v) if eco == "npm" else pypi.release(adv.name, v, attempts=1)
                    if rel is None:
                        return
                    record(rel, 1, adv.id, {"label_ns": adv.published_ns}, client)
                    with LOCK:
                        FAMILIES[fam] = FAMILIES.get(fam, 0) + 1
                        got[0] += 1
                        done.add(key)
                        POS_KEYS.add(rel.key())
                        if got[0] % 25 == 0:
                            log(f"{eco} positives {got[0]}/{want}")
                    return
        except Exception as exc:  # network hiccups: skip the item
            log("pos skip", vid, type(exc).__name__, str(exc)[:80])

    for i in range(0, min(len(ids), max_scan), 64):
        if got[0] >= want:
            break
        list(pool.map(one, ids[i:i + 64]))
    log(f"{eco} positives done: {got[0]}")


def benign_ok(client, rel) -> bool:
    try:
        pub = datetime.fromisoformat(rel.published_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    if not (NOW - timedelta(days=60) <= pub <= NOW - timedelta(days=10)):
        return False
    return not query_api(rel.ecosystem, rel.name, rel.version, client)


def npm_negatives(want: int, client, pool, done: set[str]) -> None:
    head = int(client.get(NPM_CHANGES, params={"descending": "true", "limit": 1}, headers=UA).json()["last_seq"])
    got = [sum(1 for k in done if k.startswith("npm:") and k not in POS_KEYS)]
    rnd = random.Random(1)

    def one(name):
        if got[0] >= want:
            return
        try:
            r = client.get(f"{NPM_REGISTRY}/{npm_path(name)}", headers=UA)
            if r.status_code != 200 or len(r.content) > 8 * 1024 * 1024:
                return
            doc = r.json()
            times = {v: t for v, t in (doc.get("time") or {}).items() if v in (doc.get("versions") or {})}
            if not times:
                return
            # newest version that is already past the maturity window
            cutoff = (NOW - timedelta(days=10)).isoformat().replace("+00:00", "Z")
            old = {v: t for v, t in times.items() if t <= cutoff and v != SECURITY_HOLDING}
            if not old or SECURITY_HOLDING in times:
                return
            v = max(old, key=lambda k: old[k])
            rel = npm_release(doc, v)
            if rel is None or rel.key() in done or not benign_ok(client, rel):
                return
            record(rel, 0, "no-advisory-after-10d", {}, client)
            with LOCK:
                got[0] += 1
                done.add(rel.key())
                if got[0] % 50 == 0:
                    log(f"npm negatives {got[0]}/{want}")
        except Exception as exc:
            log("neg skip", name, type(exc).__name__, str(exc)[:80])

    while got[0] < want:
        since = head - rnd.randint(4_000_000, 24_000_000)   # roughly 10-60 days back
        try:
            d = client.get(NPM_CHANGES, params={"since": since, "limit": 300}, headers=UA).json()
        except Exception as exc:
            log("npm changes fetch failed:", type(exc).__name__)
            time.sleep(5)
            continue
        names = [r["id"] for r in d.get("results", []) if not r.get("deleted") and not r["id"].startswith("_design/")]
        rnd.shuffle(names)
        picked, owners = [], set()
        for n in names:   # one package per publisher prefix per window: monorepo bursts are not 30 samples
            owner = n.split("/")[0] if n.startswith("@") else n.split(".")[0].split("-")[0]
            if owner not in owners:
                owners.add(owner)
                picked.append(n)
        list(pool.map(one, picked[:8]))
    log(f"npm negatives done: {got[0]}")


def pypi_negatives(want: int, client, pool, done: set[str]) -> None:
    rpc = xmlrpc.client.ServerProxy("https://pypi.org/pypi", use_builtin_types=True)
    last = int(rpc.changelog_last_serial())
    feed = PypiFeed(since=0, client=client)
    got = [sum(1 for k in done if k.startswith("PyPI:") and k not in POS_KEYS)]
    rnd = random.Random(2)

    def one(ev):
        name, version = ev
        if got[0] >= want or f"PyPI:{name}@{version}" in done:
            return
        try:
            rel = feed.release(name, version, attempts=1)
            if rel is None or rel.key() in done or not benign_ok(client, rel):
                return
            record(rel, 0, "no-advisory-after-10d", {}, client)
            with LOCK:
                got[0] += 1
                done.add(rel.key())
                if got[0] % 50 == 0:
                    log(f"PyPI negatives {got[0]}/{want}")
        except Exception as exc:
            log("neg skip", name, type(exc).__name__, str(exc)[:80])

    while got[0] < want:
        try:
            ev = rpc.changelog_since_serial(last - rnd.randint(600_000, 3_000_000))
        except Exception as exc:
            log("pypi changelog fetch failed:", type(exc).__name__)
            time.sleep(5)
            continue
        cands = list({(e[0], e[1]) for e in ev if e[3] == "new release" and e[1]})
        rnd.shuffle(cands)
        list(pool.map(one, cands[:40]))
    log(f"PyPI negatives done: {got[0]}")


POS_KEYS: set[str] = set()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--npm-pos", type=int, default=700)
    ap.add_argument("--pypi-pos", type=int, default=120)
    ap.add_argument("--npm-neg", type=int, default=1400)
    ap.add_argument("--pypi-neg", type=int, default=700)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--only", choices=["pos", "neg"], default=None)
    ap.add_argument("--out", default=None, help="output JSONL (default $WARDMOTH_HOME/train/dataset.jsonl)")
    a = ap.parse_args()
    global OUT
    if a.out:
        OUT = Path(a.out)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    done = load_done()
    if OUT.exists():
        for line in OUT.read_text().splitlines():
            r = json.loads(line)
            if r["label"] == 1:
                POS_KEYS.add(r["key"])
    if OUT.exists():
        for line in OUT.read_text().splitlines():
            r = json.loads(line)
            if r["label"] == 1:
                FAMILIES[family(r["name"])] = FAMILIES.get(family(r["name"]), 0) + 1
    log(f"resuming with {len(done)} rows")
    client = httpx.Client(timeout=30, follow_redirects=False,
                          limits=httpx.Limits(max_connections=a.workers * 2, max_keepalive_connections=a.workers * 2))
    with ThreadPoolExecutor(a.workers) as pool:
        if a.only != "neg":
            positives("npm", a.npm_pos, client, pool, done)
            positives("PyPI", a.pypi_pos, client, pool, done)
        if a.only != "pos":
            npm_negatives(a.npm_neg, client, pool, done)
            pypi_negatives(a.pypi_neg, client, pool, done)
    log("dataset complete", OUT)


if __name__ == "__main__":
    sys.exit(main())
