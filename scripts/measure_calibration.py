"""What correcting the reference miner to the live share of malicious releases changes.

    python -m scripts.measure_calibration --db <validator.sqlite> [--db ...] [--write]

The registry model is fitted with the two classes weighted equally (a prior of 0.5) and shifts its
log-odds to an assumed live prior when it answers. Until 2026-12-14 that was 0.02. This scores both,
with the validator's proper scoring rule, on:

* benign: every npm release our validators sampled that has something to run and is not labelled
  malicious, with the miner's own answer at the time (shifted for "after"). Archives are downloaded
  and read, never run; a release the registry no longer serves is left out.
* malicious: the held-out rows of the training data (the newest quarter of each class, and a quarter
  of the name families), scored by a model fitted without them. **These are old advisories with the
  artifact still on the registry, not a sample of live npm traffic**, so the catch side is the
  optimistic one.

The "score" is the expected skill against the best constant guess when a share ``live`` of releases
is malicious. The shift is monotone, so it changes no ranking and no gate result.
"""
from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from scripts.measure_inert import answered, inspect
from scripts.train_detector import HOME, family          # the split used when the model was evaluated
from subnet.miner.model import Model, fit
from subnet.scoring.engine import MinerState, Params, parts
from subnet.scoring.rules import clip, loss

REPO = Path(__file__).resolve().parents[1]
BEFORE = 0.02
THRESHOLDS = (0.5, 0.1, 0.02)


def shifted(p: float, old: float, new: float) -> float:
    logit = lambda x: math.log(x / (1 - x))
    x = min(max(p, 5e-7), 1 - 5e-7)                # answers are stored to a millionth
    return 1 / (1 + math.exp(-(logit(x) + logit(new) - logit(old))))


def held_out(data: list[Path], l2: float = 2.0, epochs: int = 400) -> dict[str, list[tuple[float, int]]]:
    """Out-of-sample log-odds at the training prior, per split, for the test rows' labels."""
    rows = {}
    for path in data:
        for line in path.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                rows.setdefault(r["key"], r)
    rows = [r for r in rows.values() if r["ecosystem"] == "npm"]

    def newest(rs):
        rs = sorted(rs, key=lambda r: r["published_at"])
        k = int(len(rs) * 0.75)
        return rs[:k], rs[k:]

    splits = {}
    trp, tep = newest([r for r in rows if r["label"] == 1])
    trn, ten = newest([r for r in rows if r["label"] == 0])
    splits["newest quarter"] = (trp + trn, tep + ten)
    fams = sorted({family(r["name"]) for r in rows})
    random.Random(7).shuffle(fams)
    held = set(fams[: len(fams) // 4])
    splits["held-out name families"] = ([r for r in rows if family(r["name"]) not in held],
                                        [r for r in rows if family(r["name"]) in held])
    out = {}
    for name, (train, test) in splits.items():
        m = fit([r["features"] for r in train], [r["label"] for r in train], l2=l2, epochs=epochs, live_prior=BEFORE)
        out[name] = [(m.predict(r["features"], prior=m.train_prior), r["label"]) for r in test]
    return out


def score(malicious: list[float], benign: list[float], live: float) -> dict:
    """Expected skill, and what follows from it, for answers ``malicious`` and ``benign``."""
    caught = statistics.fmean(loss(clip(p), 1) for p in malicious)
    alarms = statistics.fmean(loss(clip(p), 0) for p in benign)
    constant = live * loss(clip(live), 1) + (1 - live) * loss(clip(live), 0)
    skill = 1 - (live * caught + (1 - live) * alarms) / constant
    others = {"s": MinerState(0.5, 9)}       # someone is being paid for synthetic challenges
    syn, real = parts({"h": MinerState(skill, 9)}, others, Params(), {"h": 1.0})
    at = {}
    for t in THRESHOLDS:
        tpr = sum(p >= t for p in malicious) / len(malicious)
        fpr = sum(p >= t for p in benign) / len(benign)
        at[str(t)] = {"caught": round(tpr, 3), "false_alarms": round(fpr, 5),
                      "precision": round(live * tpr / (live * tpr + (1 - live) * fpr), 3) if tpr + fpr else None}
    return {"mean_false_alarm_loss": float(f"{alarms:.3g}"), "mean_loss_on_malicious": float(f"{caught:.3g}"),
            "best_constant_loss": float(f"{constant:.3g}"), "expected_real_world_score": round(skill, 3),
            "burned_if_it_passes_the_gate": round(1 - sum(syn.values()) - sum(real.values()), 3),
            "burned_if_it_does_not": round(1 - Params().synthetic_cap, 3), "at_thresholds": at}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", type=Path, action="append", required=True)
    ap.add_argument("--data", type=Path, action="append",
                    default=None, help="training rows (default: the two files train_detector reads)")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    data = a.data or [HOME / "train" / "dataset.jsonl", HOME / "train" / "dataset_neg.jsonl"]
    rates = json.loads((REPO / "docs" / "attack-run" / "real-positive-rate.json").read_text(encoding="utf-8"))
    inert = json.loads((REPO / "docs" / "attack-run" / "false-alarms.json").read_text(encoding="utf-8"))["inert_share"]
    live = rates["share_of_sampled_releases_expected_malicious"] / (1 - inert)     # among releases with code
    after = Model.load().live_prior

    rows = answered(a.db)
    client = httpx.Client(timeout=30, follow_redirects=False)
    with ThreadPoolExecutor(6) as threads:
        verdicts = list(threads.map(lambda r: inspect(client, r[0]), rows))
    benign = [p for (_, p), v in zip(rows, verdicts) if v == "runs"]
    splits = held_out(data)
    out = {"live_share_measured": float(f"{live:.3g}"), "prior_before": BEFORE, "prior_after": after,
           "benign_releases": len(benign), "splits": {}}
    for name, test in splits.items():
        bad = [p for p, y in test if y == 1]           # at the training prior, 0.5
        out["splits"][name] = {"malicious_rows": len(bad), **{
            label: score([shifted(p, 0.5, prior) for p in bad], [shifted(p, BEFORE, prior) for p in benign], live)
            for label, prior in (("before", BEFORE), ("after", after))}}
    if a.write:
        (REPO / "docs" / "attack-run" / "calibration.json").write_text(json.dumps(out, indent=1), newline="\n")
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
