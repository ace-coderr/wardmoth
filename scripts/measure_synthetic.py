"""Offline replay of the synthetic source: build variants from real releases, run the miner
strategies on them in process, and score them with the validator's scoring engine.

    python -m scripts.measure_synthetic --db <a validator.sqlite> --n 100 \
        [--private-catalog file] [--out docs/attack-run/synthetic-offline.json]

This is a measurement for the hostile audit, not a result from the subnet: there is no chain,
no deadline and no network between miner and validator. Answers are committed in a fixed
order (the instant constant answers first), which is the worst case for the honest miner's
originality credit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sqlite3
import sys
import time
from pathlib import Path

import httpx

from feeds import download
from subnet.protocol.models import Challenge, Release, Sealed
from subnet.scoring.engine import Answer, Item, Params, score_round
from subnet.synthetic import build, catalog
from subnet.validator.synthetic import suitable_base

ORDER = ("lazy", "spammer", "overfit", "honest", "twin")


def half(base: Release) -> int:
    """Base releases are split by name: one half trains the honest miner, the other measures."""
    return hashlib.sha256(base.name.encode()).digest()[0] % 2


def variants(db: str, n: int, private: str | None, seed: int, *, private_share: float = 0.5, part: int = 1):
    rnd = random.Random(seed)
    public, mine = catalog.load(private)
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = [Release.model_validate_json(r[0]) for r in c.execute("SELECT release FROM items WHERE ecosystem='npm' AND source='feed'")]
    rows = [r for r in rows if suitable_base(r) and half(r) == part]
    rnd.shuffle(rows)
    client = httpx.Client(follow_redirects=False)
    made = 0
    for base in rows:
        if made >= n:
            return
        kind = "malicious" if made % 2 else "benign"
        hidden = bool(mine) and rnd.random() < private_share
        template = rnd.choice([t for t in (mine if hidden else public) if t["kind"] == kind])
        try:
            v = build.mutate(base, download.fetch(base.tarball_url, base.tarball_integrity, client=client), template, rnd)
        except (download.UnsafeArchive, build.Unsuitable, httpx.HTTPError, OSError, ValueError, KeyError):
            continue
        made += 1
        yield v, hidden


def measure(db: str, n: int, private: str | None, seed: int = 0, private_share: float = 0.5) -> dict:
    from attacks import strategies
    from subnet.miner import analyze
    from subnet.miner.honest import HonestStrategy

    store: dict[str, bytes] = {}
    analyze.fetch_artifact = lambda url, sha, client=None: store[sha]
    download.fetch_artifact = lambda url, sha, caps=None, client=None: store[sha]
    honest = HonestStrategy()
    who = {"lazy": strategies.load("lazy"), "spammer": strategies.load("spammer"), "overfit": strategies.load("overfit"),
           "honest": honest, "twin": strategies.load("twin", inner=honest, delay="0")}
    items, answers, rows = [], [], []
    for i, (v, hidden) in enumerate(variants(db, n, private, seed, private_share=private_share)):
        store[v.sha256] = v.data
        ch = Challenge.make(netuid=0, validator_hotkey="5" * 48, release=v.release, stage=0, window_s=60, now_ns=1000 * (i + 1),
                            synthetic=Sealed(commitment="0" * 64, artifact_sha256=v.sha256, artifact_port=1))
        items.append(Item(ch.challenge_id, 0, v.label, 10**18, release=v.release.key()))
        row = {"label": v.label, "private": hidden, "template": "private" if hidden else v.template}   # their names stay private
        for order, name in enumerate(ORDER):
            d = who[name].decide(ch, 30.0)
            answers.append(Answer(ch.challenge_id, name, None if d.abstain else d.probability, ch.issued_at_ns + order + 1))
            row[name] = None if d.abstain else round(d.probability, 4)
        rows.append(row)

    def scores(subset):
        ids = {it.challenge_id for it, r in zip(items, rows) if subset(r)}
        res = score_round([it for it in items if it.challenge_id in ids], [a for a in answers if a.challenge_id in ids], ORDER, Params())
        return {m: {"skill": round(r.skill, 4), "tp": r.tp, "fp": r.fp, "tn": r.tn, "fn": r.fn} for m, r in res.miners.items()}

    return {"measured": "offline replay, not a subnet result", "at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
            "private_share": private_share,
            "variants": len(rows), "malicious": sum(r["label"] for r in rows), "private_template_variants": sum(r["private"] for r in rows),
            "all": scores(lambda r: True), "public_templates": scores(lambda r: not r["private"]),
            "private_templates": scores(lambda r: r["private"]), "answers": rows}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--private-catalog", default=None)
    ap.add_argument("--private-share", type=float, default=0.8, help="share of variants from private templates")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=None, type=Path)
    a = ap.parse_args()
    out = measure(a.db, a.n, a.private_catalog, a.seed, a.private_share)
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(out, indent=1), newline="\n")
    print(f"{out['variants']} variants, {out['malicious']} malicious, {out['private_template_variants']} from private templates")
    for part in ("all", "public_templates", "private_templates"):
        print(part, {m: v["skill"] for m, v in out[part].items()})
    h = out["all"]["honest"]
    print("honest confusion (tp fp tn fn):", h["tp"], h["fp"], h["tn"], h["fn"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
