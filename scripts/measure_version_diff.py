"""The version-diff attack on the synthetic pool, measured offline.

A miner that watches the public registry feed can index recent releases. For a challenge it finds
the release the variant was cloned from, subtracts it, and classifies only what was added.

    python -m scripts.measure_version_diff --db <validator.sqlite> [--private-catalog <file>]

Writes docs/attack-run/version-diff.json: how often the original is recovered, and the score of
classifying the difference next to detector v2 reading the whole package. Nothing is installed or
run. This is an attack on our own challenge source; no miner in this repository uses it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sqlite3
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from feeds import download
from scripts.detector_v2 import REPO, half, skills
from subnet.miner import capability
from subnet.miner.features import FEATURES_V2, vector
from subnet.miner.honest import DETECTORS
from subnet.miner.model import Model
from subnet.protocol.models import Release
from subnet.synthetic import build, catalog
from subnet.validator.synthetic import suitable_base


def contents(data: bytes) -> tuple[dict[str, str], dict]:
    """(path -> script text, package.json) of one archive, read and then deleted."""
    with download.unpacked(data) as ex:
        files = dict(download.iter_text_files(ex, (*capability.SCRIPT_EXTS, "package.json")))
    files = {p.split("/", 1)[1] if "/" in p else p: t for p, t in files.items()}
    try:
        manifest = json.loads(files.pop("package.json", "{}"))
    except ValueError:
        manifest = {}
    return files, manifest if isinstance(manifest, dict) else {}


def lines_of(files: dict[str, str]) -> set[str]:
    return {ln.strip() for t in files.values() for ln in t.splitlines() if len(ln.strip()) > 12}


class Index:
    """Line -> releases that contain it, so the closest original is found without comparing pairs."""

    def __init__(self):
        self.releases: list[tuple[str, dict, dict, set]] = []
        self.where: dict[str, list[int]] = {}

    def add(self, key: str, files: dict, manifest: dict) -> None:
        lines = lines_of(files)
        for ln in lines:
            self.where.setdefault(ln, []).append(len(self.releases))
        self.releases.append((key, files, manifest, lines))

    def closest(self, files: dict) -> tuple[int, float] | None:
        lines, votes = lines_of(files), Counter()
        for ln in lines:
            hit = self.where.get(ln, ())
            if len(hit) <= 3:                       # boilerplate shared by many packages says nothing
                votes.update(hit)
        if not votes:
            return None
        best, n = votes.most_common(1)[0]
        return best, n / max(1, len(lines))


def difference(files: dict, manifest: dict, original: tuple) -> tuple[list[tuple[str, str]], dict]:
    """What the variant adds: new lines of each file, new files whole, new install hooks."""
    _, old_files, old_manifest, _ = original
    added = []
    for path, text in files.items():
        old = {ln for ln in old_files.get(path, "").splitlines()}
        new = [ln for ln in text.splitlines()[1:] if ln not in old] if path in old_files else text.splitlines()[1:]
        if new:
            added.append((path, "\n".join(new)))
    before = {k: str(v) for k, v in (old_manifest.get("scripts") or {}).items()}
    hooks = {k: str(v) for k, v in (manifest.get("scripts") or {}).items()
             if k in capability.HOOKS and not str(v).endswith(before.get(k, "\0"))}
    return added, hooks


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--private-catalog", default=None)
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--index", type=int, default=800, help="releases the attacker has indexed")
    ap.add_argument("--seed", type=int, default=23)
    a = ap.parse_args()
    public, mine = catalog.load(a.private_catalog)
    templates = mine or public
    c = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True)
    pool = [Release.model_validate_json(r[0]) for r in c.execute("SELECT release FROM items WHERE ecosystem='npm' AND source='feed'")]
    pool = [r for r in pool if suitable_base(r) and half(r) == 1]
    rnd = random.Random(a.seed)
    rnd.shuffle(pool)
    client = httpx.Client(timeout=30, follow_redirects=False)

    def fetch(base: Release):
        try:
            return base, download.fetch(base.tarball_url, base.tarball_integrity, client=client)
        except (download.UnsafeArchive, httpx.HTTPError, OSError, ValueError):
            return base, None

    index, bases = Index(), []
    with ThreadPoolExecutor(6) as threads:
        for base, data in threads.map(fetch, pool[: a.index]):
            if data is None:
                continue
            try:
                index.add(base.key(), *contents(data))
                bases.append((base, data))
            except (download.UnsafeArchive, OSError, ValueError):
                continue
    print(f"indexed {len(bases)} releases", flush=True)

    model = Model.load(DETECTORS["v2"][1])
    rows, recovered = [], 0
    for base, data in bases:
        if len(rows) >= a.n:
            break
        kind = "malicious" if len(rows) % 2 else "benign"
        try:
            v = build.mutate(base, data, rnd.choice([t for t in templates if t["kind"] == kind]), rnd)
        except (build.Unsuitable, download.UnsafeArchive, OSError, ValueError, KeyError):
            continue
        files, manifest = contents(v.data)
        hooks_all = v.release.metadata.get("install_scripts") or {}

        def predict(source: list, hooks: dict) -> float:
            code, _ = capability.analyse(source, hooks)
            feats, _ = vector("npm", v.release.name, v.release.version, v.release.published_at, v.release.metadata, code, FEATURES_V2)
            return model.predict(feats, 0.5)

        found = index.closest(files)
        whole = predict(list(files.items()), hooks_all)
        diff = whole
        right = False
        if found and found[1] >= 0.3:
            original = index.releases[found[0]]
            right = original[0] == base.key()
            diff = predict(*difference(files, manifest, original))
        recovered += right
        rows.append({"label": v.label, "found": right, "whole": whole, "diff": diff})

    miners = {"detector v2 on the whole package": lambda r: r["whole"], "version diff, then detector v2": lambda r: r["diff"]}
    out = {"measured": "offline replay, not subnet results", "at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
           "templates": "private" if mine else "public", "variants": len(rows), "malicious": sum(r["label"] for r in rows),
           "indexed_releases": len(bases), "original_recovered": round(recovered / max(1, len(rows)), 3),
           "all": skills(rows, miners),
           "where_the_original_was_recovered": skills([r for r in rows if r["found"]], miners)}
    path = REPO / "docs" / "attack-run" / "version-diff.json"
    path.write_text(json.dumps(out, indent=1), newline="\n")
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
