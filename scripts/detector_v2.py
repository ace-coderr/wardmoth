"""Train detector v2 and measure it on template families it never saw, next to detector v1.

    python -m scripts.detector_v2 variants --db <validator.sqlite> --private-catalog <file>
    python -m scripts.detector_v2 train       # public families only
    python -m scripts.detector_v2 evaluate    # writes docs/DETECTOR_V2_METRICS.json

``variants`` turns real npm releases into synthetic variants and keeps both detectors' features.
Base releases are split by name: half 0 trains, half 1 measures. ``train`` reads public-template
variants of half 0 and the real labelled releases (scripts/build_capability_set.py), and chooses
its settings by leaving one public family out at a time. ``evaluate`` then tests on:

* the validator's private templates, none of which any training or tuning step ever read;
* each public family in turn, with a model trained on the other three;
* real npm releases, split by time and by name family.

The detector itself (subnet/miner) imports none of the generator; only this script does.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from feeds import download
from scripts.train_detector import auc, family
from scripts.train_synthetic import loss
from subnet.miner import analyze, capability
from subnet.miner.features import FEATURES, FEATURES_V2
from subnet.miner.honest import DETECTORS
from subnet.miner.model import DEFAULT_PATH, Model, fit
from subnet.protocol.models import Challenge, Release, Sealed
from subnet.scoring.engine import Answer, Item, Params, score_round
from subnet.synthetic import build, catalog
from subnet.validator.synthetic import suitable_base

HOME = Path(os.environ.get("WARDMOTH_HOME", Path.home() / ".wardmoth"))
VARIANTS = HOME / "train" / "variants_v2.jsonl"
REAL = HOME / "train" / "dataset_v2.jsonl"
REAL_MODEL = DEFAULT_PATH.with_name("model_v2.json")     # measured, not used by the miner
REPO = Path(__file__).resolve().parents[1]

# public templates grouped by behaviour; the benign ones are dealt out so every fold has both classes
FAMILIES = {
    "sends the environment or identity out at install": ["m-env-post", "m-dns-beacon", "m-token-read", "b-comments", "b-dependency"],
    "runs hidden code": ["m-obfuscated-eval", "b-helper", "b-asset"],
    "downloads through a shell at install": ["m-shell-pipe", "b-thanks-hook", "b-diagnostics"],
    "lookalike name with an install hook": ["m-lookalike-hook", "b-update-check", "b-extension"],
}
BINARY = tuple(capability.CAPABILITIES)


def half(base: Release) -> int:
    return hashlib.sha256(base.name.encode()).digest()[0] % 2


def variants(db: str, private: str, per_template: int, seed: int) -> None:
    from attacks import strategies

    public, mine = catalog.load(private)
    if not mine:
        raise SystemExit("no private templates to test on")
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    pool = [Release.model_validate_json(r[0]) for r in c.execute("SELECT release FROM items WHERE ecosystem='npm' AND source='feed'")]
    pool = [r for r in pool if suitable_base(r)]
    rnd = random.Random(seed)
    rnd.shuffle(pool)
    bases = {h: [r for r in pool if half(r) == h] for h in (0, 1)}
    jobs = [(t, 0, False) for t in public] + [(t, 1, False) for t in public] + [(t, 1, True) for t in mine]
    jobs = [(t, h, private_) for t, h, private_ in jobs for _ in range(per_template)]
    rnd.shuffle(jobs)

    store: dict[str, bytes] = {}
    analyze.fetch_artifact = lambda url, sha, client=None: store[sha]
    download.fetch_artifact = lambda url, sha, caps=None, client=None: store[sha]
    overfit = strategies.load("overfit")
    client = httpx.Client(timeout=30, follow_redirects=False)

    def fetch(base: Release):
        try:
            return base, download.fetch(base.tarball_url, base.tarball_integrity, client=client)
        except (download.UnsafeArchive, httpx.HTTPError, OSError, ValueError):
            return base, None

    VARIANTS.parent.mkdir(parents=True, exist_ok=True)
    used, made = {0: 0, 1: 0}, 0
    with VARIANTS.open("w") as out, ThreadPoolExecutor(6) as threads:
        for h in (0, 1):
            queue = [j for j in jobs if j[1] == h]
            supply = iter(bases[h])
            while queue:
                batch = [b for b in (next(supply, None) for _ in range(12)) if b is not None]
                if not batch:
                    print(f"ran out of half-{h} base releases with {len(queue)} variants to go")
                    break
                for base, data in threads.map(fetch, batch):
                    if data is None or not queue:
                        continue
                    template, _, is_private = queue[0]
                    try:
                        v = build.mutate(base, data, template, rnd)
                    except (build.Unsuitable, download.UnsafeArchive, OSError, ValueError, KeyError):
                        continue
                    queue.pop(0)
                    store.clear()
                    store[v.sha256] = v.data
                    ch = Challenge.make(netuid=0, validator_hotkey="5" * 48, release=v.release, stage=0, window_s=60,
                                        now_ns=1000 * (made + 1),
                                        synthetic=Sealed(commitment="0" * 64, artifact_sha256=v.sha256, artifact_port=1))
                    art = ("u", v.sha256)
                    one, two = analyze.analyse(v.release, detector="v1", artifact=art), analyze.analyse(v.release, detector="v2", artifact=art)
                    out.write(json.dumps({"label": v.label, "template": v.template, "private": is_private, "half": h,
                                          "v1": one.features, "v2": two.features,
                                          "overfit": overfit.decide(ch, 30.0).probability}) + "\n")
                    used[h] += 1
                    made += 1
                    if made % 100 == 0:
                        print(f"{made} variants", flush=True)
    print(f"wrote {made} variants ({used[0]} to train on, {used[1]} to test on)")


def rows(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def fit_v2(data: list[tuple[dict, int]], l2: float, live_prior: float) -> Model:
    return fit([x for x, _ in data], [y for _, y in data], l2=l2, epochs=600, live_prior=live_prior, features=FEATURES_V2,
               toward=capability.PRIOR, binary=BINARY, nonneg=BINARY)


def soften(m: Model, temperature: float) -> Model:
    """Train and live priors are both 0.5 here, so this is a plain temperature on the log-odds."""
    m.weights = [w * temperature for w in m.weights]
    m.bias *= temperature
    return m


def train() -> None:
    syn = [r for r in rows(VARIANTS) if r["half"] == 0]
    assert not any(r["private"] for r in syn), "private templates must never be trained on"
    real = [(r["features"], r["label"]) for r in rows(REAL)]
    best = None
    for with_real in (False, True):
        for l2 in (3.0, 10.0, 30.0, 100.0, 300.0):
            scores = []
            for names in FAMILIES.values():
                data = [(r["v2"], r["label"]) for r in syn if r["template"] not in names] + (real if with_real else [])
                m = fit_v2(data, l2, 0.5)
                # train_prior is 0.5 (classes are balanced by weight), so score() is already at the live prior
                scores += [(m.score(r["v2"]), r["label"]) for r in syn if r["template"] in names]
            for t in (0.2, 0.35, 0.5, 0.75, 1.0, 1.5):
                held = sum(loss(1 / (1 + math.exp(-max(-30.0, min(30.0, t * z)))), y) for z, y in scores) / len(scores)
                if best is None or held < best[0]:
                    best = (held, with_real, l2, t)
            print(f"real={with_real} l2={l2}: best so far {best[0]:.5f}", flush=True)
    held, with_real, l2, t = best
    data = [(r["v2"], r["label"]) for r in syn] + (real if with_real else [])
    m = soften(fit_v2(data, l2, 0.5), t)
    stamp = time.strftime("%Y-%m-%d", time.gmtime())
    m.meta = {"trained_on": len(data), "synthetic": len(syn), "real": len(data) - len(syn), "templates": "public only",
              "l2": l2, "temperature": t, "held_out_family_loss": round(held, 5), "at": stamp}
    m.save(DETECTORS["v2"][0])
    r = fit_v2(real, 10.0, Model.load(DEFAULT_PATH).live_prior)
    r.meta = {"trained_on": len(real), "malicious": sum(y for _, y in real), "l2": 10.0, "templates": "none", "at": stamp}
    r.save(REAL_MODEL)
    print(f"synthetic model: real rows {'included' if with_real else 'left out'}, l2={l2}, temperature={t}, "
          f"left-out-family loss {held:.5f}; real model: {len(real)} releases")


def skills(subset: list[dict], miners: dict) -> dict:
    """The validator's own round score (skill against the constant baseline) for each way of answering."""
    items = [Item(f"{i:064x}", 0, r["label"], 10**18, release=str(i)) for i, r in enumerate(subset)]
    names = list(miners)
    answers = [Answer(it.challenge_id, name, float(miners[name](r)), k + 1)
               for it, r in zip(items, subset) for k, name in enumerate(names)]
    out = {}
    for name in names:                       # one at a time: nobody's originality depends on the others
        res = score_round(items, [a for a in answers if a.miner == name], [name], Params()).miners[name]
        out[name] = {"skill": round(res.skill, 4), "tp": res.tp, "fp": res.fp, "tn": res.tn, "fn": res.fn}
    return out


def evaluate() -> None:
    every, real = rows(VARIANTS), rows(REAL)
    syn0 = [r for r in every if r["half"] == 0]
    test = [r for r in every if r["half"] == 1]
    hidden = [r for r in test if r["private"]]
    shown = [r for r in test if not r["private"]]
    v1, v2 = Model.load(DETECTORS["v1"][0]), Model.load(DETECTORS["v2"][0])
    v2_real = Model.load(REAL_MODEL)
    meta = v2.meta
    cheats = {"spammer": lambda r: 1.0, "always-safe": lambda r: 0.0, "template matcher": lambda r: r["overfit"]}
    everyone = {"detector v1": lambda r: v1.predict(r["v1"], 0.5), "detector v2": lambda r: v2.predict(r["v2"], 0.5),
                "v2 trained on real releases only": lambda r: v2_real.predict(r["v2"], 0.5), **cheats}

    folds = {}
    for family_name, names in FAMILIES.items():
        train_rows = [r for r in syn0 if r["template"] not in names]
        one = fit([r["v1"] for r in train_rows], [r["label"] for r in train_rows], l2=100.0, epochs=250, live_prior=0.5)
        one = soften(one, 0.5)
        two = fit_v2([(r["v2"], r["label"]) for r in train_rows]
                     + ([(r["features"], r["label"]) for r in real] if meta["real"] else []), meta["l2"], 0.5)
        two = soften(two, meta["temperature"])
        part = [r for r in shown if r["template"] in names]
        folds[family_name] = {"variants": len(part), "malicious": sum(r["label"] for r in part),
                              **skills(part, {"detector v1": lambda r: one.predict(r["v1"], 0.5),
                                              "detector v2": lambda r: two.predict(r["v2"], 0.5), **cheats})}

    out = {
        "measured": "offline replay on held-out data, not subnet results",
        "at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "private_templates": {"variants": len(hidden), "malicious": sum(r["label"] for r in hidden),
                              **skills(hidden, everyone)},
        "left_out_public_family": folds,
        "synthetic_model": meta,
        "real_releases": real_splits(real),
    }
    path = REPO / "docs" / "DETECTOR_V2_METRICS.json"
    path.write_text(json.dumps(out, indent=1), newline="\n")
    print(json.dumps({k: out[k] for k in ("private_templates", "left_out_public_family", "real_releases")}, indent=1))


def real_splits(real: list[dict]) -> dict:
    """Both detectors trained and tested on exactly the same real releases."""
    old = {}
    for name in ("dataset.jsonl", "dataset_neg.jsonl"):
        old.update({r["key"]: r["features"] for r in rows(HOME / "train" / name)})
    data = [{**r, "v1": old[r["key"]], "v2": r["features"]} for r in real]
    prior = Model.load(DEFAULT_PATH).live_prior

    def by_time(label):
        rs = sorted((r for r in data if r["label"] == label), key=lambda r: r["published_at"])
        return rs[: int(len(rs) * 0.75)], rs[int(len(rs) * 0.75):]

    names = sorted({family(r["name"]) for r in data})
    random.Random(7).shuffle(names)
    held = set(names[: len(names) // 4])
    splits = {"newest quarter held out": (by_time(1)[0] + by_time(0)[0], by_time(1)[1] + by_time(0)[1]),
              "name families held out": ([r for r in data if family(r["name"]) not in held],
                                         [r for r in data if family(r["name"]) in held])}
    out = {}
    for split, (tr, te) in splits.items():
        one = fit([r["v1"] for r in tr], [r["label"] for r in tr], l2=2.0, epochs=400, live_prior=prior, features=FEATURES)
        two = fit_v2([(r["v2"], r["label"]) for r in tr], 10.0, prior)
        y = [r["label"] for r in te]
        share = sum(y) / len(y)
        entry = {"test_rows": len(te), "malicious": sum(y)}
        for name, m, key in (("detector v1", one, "v1"), ("detector v2", two, "v2")):
            probs = [m.predict(r[key], share) for r in te]
            tp = sum(p >= 0.5 and t for p, t in zip(probs, y))
            fp = sum(p >= 0.5 and not t for p, t in zip(probs, y))
            entry[name] = {"skill": skills(te, {name: lambda r: m.predict(r[key], share)})[name]["skill"],
                           "roc_auc": round(auc([m.score(r[key]) for r in te], y), 3),
                           "recall_at_0.5": round(tp / max(1, sum(y)), 3), "false_alarms_at_0.5": round(fp / max(1, len(y) - sum(y)), 3)}
        out[split] = entry
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="step", required=True)
    v = sub.add_parser("variants")
    v.add_argument("--db", required=True)
    v.add_argument("--private-catalog", required=True)
    v.add_argument("--per-template", type=int, default=20)
    v.add_argument("--seed", type=int, default=11)
    sub.add_parser("train")
    sub.add_parser("evaluate")
    a = ap.parse_args()
    if a.step == "variants":
        variants(a.db, a.private_catalog, a.per_template, a.seed)
    else:
        {"train": train, "evaluate": evaluate}[a.step]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
