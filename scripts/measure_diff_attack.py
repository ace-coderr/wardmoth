"""Measure the diff attack (attacks/diff.py) on the synthetic pool, offline.

    python -m scripts.measure_diff_attack --db <validator.sqlite> --private-catalog <file> --generator single

``--generator single`` builds variants from one release each, as the testnet did until
2026-12-14; ``chimera`` from modules of several releases drawn from across the registry.

Two attackers, by what they have indexed:

* ``feed``: the recent releases a miner watching the registry feed would have seen;
* ``everything``: also every release the variants were built from, as if it had indexed the
  whole registry.

Each subtracts by line or by syntax shape, then classifies what is left with a model trained
on isolated differences from public-template variants. Skill is the validator's round score;
detector v2 reading the whole package is the honest miner to beat. Nothing is installed or run.
"""
from __future__ import annotations

import argparse
import json
import random
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from attacks import diff
from feeds import download
from scripts.detector_v2 import REPO, fit_v2, half, skills, soften
from subnet.miner import capability
from subnet.miner.honest import DETECTORS
from subnet.miner.model import Model
from subnet.protocol.models import Release
from subnet.synthetic import build, catalog
from subnet.synthetic.build import suitable_base

PER_VARIANT = 3          # releases spliced into one chimera


def fetch_all(releases: list[Release], client: httpx.Client) -> list[tuple[Release, bytes]]:
    def one(r):
        try:
            return r, download.fetch(r.tarball_url, r.tarball_integrity, client=client)
        except (download.UnsafeArchive, httpx.HTTPError, OSError, ValueError):
            return r, None
    with ThreadPoolExecutor(6) as threads:
        return [(r, d) for r, d in threads.map(one, releases) if d is not None]


def cached(folder: Path | None, name: str, build_pairs) -> list:
    """(release, archive) pairs, kept in ``folder`` so a measurement can be rerun on the same
    sources. Archives are stored as downloaded and never unpacked there."""
    if folder is None:
        return build_pairs()
    listing = folder / f"{name}.jsonl"
    if listing.exists():
        return [(Release.model_validate_json(line), (folder / f"{name}-{i}.tgz").read_bytes())
                for i, line in enumerate(listing.read_text(encoding="utf-8").splitlines())]
    pairs = build_pairs()
    folder.mkdir(parents=True, exist_ok=True)
    for i, (_, data) in enumerate(pairs):
        (folder / f"{name}-{i}.tgz").write_bytes(data)
    listing.write_text("".join(r.model_dump_json() + "\n" for r, _ in pairs), encoding="utf-8")
    return pairs


def indexed(pairs: list) -> diff.Index:
    index = diff.Index()
    for _, data in pairs:
        try:
            index.add(diff.contents(data)[0])
        except (download.UnsafeArchive, OSError, ValueError):
            continue
    return index


def variants(generator: str, sources: list, templates: list, n: int, rnd: random.Random) -> list:
    """(variant, kind) pairs, half malicious, built by the generator under test."""
    out, queue = [], list(sources)
    while queue and len(out) < n:
        kind = "malicious" if len(out) % 2 else "benign"
        template = rnd.choice([t for t in templates if t["kind"] == kind])
        take = 1 if generator == "single" else PER_VARIANT
        group, queue = queue[:take], queue[take:]
        if len(group) < take:
            break
        try:
            if generator == "single":
                v = build.mutate(group[0][0], group[0][1], template, rnd)
            else:
                v = build.chimera(group, template, rnd)
        except (build.Unsuitable, download.UnsafeArchive, OSError, ValueError, KeyError):
            continue
        out.append(v)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--private-catalog", action="append", default=[], help="repeatable; each is measured on the same sources")
    ap.add_argument("--generator", choices=("single", "chimera"), required=True)
    ap.add_argument("--n", type=int, default=200, help="test variants")
    ap.add_argument("--train", type=int, default=200, help="variants the attacker trains on")
    ap.add_argument("--seed", type=int, default=23)
    ap.add_argument("--cache", type=Path, default=None, help="folder that keeps the downloaded sources")
    ap.add_argument("--predictions", type=Path, default=None,
                    help="also write what the honest, diff and template miners said about each variant")
    a = ap.parse_args()
    public = catalog.load(None)[0]
    sets = [catalog.load(p)[1] for p in a.private_catalog] or [public]
    rnd = random.Random(a.seed)
    c = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True)
    recent = [Release.model_validate_json(r[0]) for r in c.execute("SELECT release FROM items WHERE ecosystem='npm' AND source='feed'")]
    recent = [r for r in recent if suitable_base(r)]
    rnd.shuffle(recent)
    client = httpx.Client(timeout=30, follow_redirects=False)
    per = 1 if a.generator == "single" else PER_VARIANT
    need = int((a.n + a.train) * per * 1.25)
    if a.generator == "single":
        seen = cached(a.cache, "recent-single", lambda: fetch_all(recent[: max(need, 800)], client))
        sources = seen
    else:
        from subnet.synthetic.reservoir import sample
        seen = cached(a.cache, "recent", lambda: fetch_all(recent[:800], client))
        sources = cached(a.cache, "sampled", lambda: fetch_all(sample(need, client, rnd), client))
    print(f"{len(sources)} source releases, {len(seen)} recent ones", flush=True)
    train_src = [p for p in sources if half(p[0]) == 0]
    test_src = [p for p in sources if half(p[0]) == 1]
    indexes = {"feed": indexed(seen), "everything": indexed(seen + sources)}
    print("indexed", {k: v.releases for k, v in indexes.items()}, flush=True)

    methods = {"line": lambda i, f: i.unseen_lines(f), "shape": lambda i, f: i.unseen_statements(f)}
    honest = Model.load(DETECTORS["v2"][0])

    def rows_for(vs: list, index: diff.Index, method) -> list[dict]:
        out = []
        for v in vs:
            files, _ = diff.contents(v.data)
            added = method(index, files)
            total = sum(len(t.splitlines()) for t in files.values()) or 1
            out.append({"label": v.label, "diff": diff.features_of(v.release, added),
                        "whole": diff.features_of(v.release, list(files.items())),
                        "kept": min(1.0, sum(len(t.splitlines()) for _, t in added) / total)})
        return out

    train_vs = variants(a.generator, train_src, public, a.train, rnd)
    tests = [variants(a.generator, test_src, templates, a.n, random.Random(a.seed + 1)) for templates in sets]
    print(f"{len(train_vs)} to train the attacker, {[len(v) for v in tests]} to test", flush=True)
    models = {}
    for who, index in indexes.items():
        for how, method in methods.items():
            train = rows_for(train_vs, index, method)
            models[who, how] = soften(fit_v2([(r["diff"], r["label"]) for r in train], 30.0, 0.5), 1.0)
    # the control: the same training on the same variants with nothing subtracted. What the
    # attackers above gain over this is what the leak is worth; the rest is training on the generator.
    plain = rows_for(train_vs, indexes["feed"], methods["line"])
    control = soften(fit_v2([(r["whole"], r["label"]) for r in plain], 30.0, 0.5), 1.0)
    for i, test_vs in enumerate(tests):
        results = {}
        for (who, how), model in models.items():
            test = rows_for(test_vs, indexes[who], methods[how])
            key = f"{who}, by {how}"
            results[key] = {**skills(test, {"attacker": lambda r: model.predict(r["diff"], 0.5)})["attacker"],
                            "share_of_package_left_to_classify": round(sum(r["kept"] for r in test) / len(test), 3)}
        whole = skills(rows_for(test_vs, indexes["feed"], methods["line"]),
                       {"honest detector v2, whole package": lambda r: honest.predict(r["whole"], 0.5),
                        "control: same training as the attackers, nothing subtracted": lambda r: control.predict(r["whole"], 0.5)})
        out = {"measured": "offline replay, not subnet results", "at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
               "generator": a.generator, "templates": ["private set 1 (retired)", "private set 2"][i] if a.private_catalog else "public",
               "variants": len(test_vs), "malicious": sum(v.label for v in test_vs),
               "indexed_releases": {k: v.releases for k, v in indexes.items()}, **whole, "attackers": results}
        path = REPO / "docs" / "attack-run" / f"diff-attack-{a.generator}{'-set2' if i else ''}.json"
        path.write_text(json.dumps(out, indent=1), newline="\n")
        print(json.dumps(out, indent=1), flush=True)
    if a.predictions:
        from attacks.strategies import Overfit
        matcher = Overfit()
        named = [("public templates", variants(a.generator, test_src, public, a.n, random.Random(a.seed + 1)))]
        named += [(["private set 1 (retired)", "private set 2"][i], v) for i, v in enumerate(tests) if a.private_catalog]
        said = {}
        for name, vs in named:
            rows = rows_for(vs, indexes["everything"], methods["shape"])
            said[name] = [[v.label, round(honest.predict(r["whole"], 0.5), 4),
                           round(models["everything", "shape"].predict(r["diff"], 0.5), 4),
                           matcher.judge("\n".join(diff.contents(v.data)[0].values())).probability]
                          for v, r in zip(vs, rows)]
        a.predictions.write_text(json.dumps({"measured": "offline replay, not subnet results", "generator": a.generator,
                                             "columns": ["label", "honest v2", "diff attacker", "template matcher"],
                                             "sets": said}), newline="\n")
    model_for_live = models["everything", "shape"]
    model_for_live.meta = {"trained_on": len(train_vs), "what": "isolated differences of public-template variants",
                           "generator": a.generator}
    diff.MODEL_PATH.parent.mkdir(exist_ok=True)
    model_for_live.save(diff.MODEL_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
