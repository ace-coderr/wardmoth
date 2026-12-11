"""Benchmark strategies on a sealed replay set, then reveal the answer key.

Replay items are identifiers only: most malicious releases have been removed from their
registry, so an artifact exists only for benign ones. A detector that read artifacts would
see code for benign items and nothing for malicious ones, which leaks the label through
availability. So replay measures what can be known from the name alone, and the code-level
detector is measured on held-out OSV releases instead (docs/DETECTOR.md).

Strategies
  base-rate      constant prediction at the set's own base rate (skill 0 by construction)
  always-flag    p = 1
  always-safe    p = 0
  name-only      logistic model on name features, trained on the detector dataset with every
                 name in this replay set removed
  osv-lookup     queries OSV for each release: perfect here, and worthless live, because the
                 advisory does not exist when a release is new

Usage:  python scripts/run_replay.py [--set bittensor-2025-2026] [--no-reveal]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from train_detector import auc  # noqa: E402

from groundtruth.osv import query_api  # noqa: E402
from groundtruth.replay import load_sealed, verify_reveal  # noqa: E402
from subnet.miner.features import name_features  # noqa: E402
from subnet.miner.model import fit  # noqa: E402
from subnet.scoring.engine import Answer, Item, score_round  # noqa: E402

HOME = Path(os.environ.get("WARDMOTH_HOME", Path.home() / ".wardmoth"))
REPO = Path(__file__).resolve().parents[1]
NAME_KEYS = ["n_popular", "n_typo", "n_impersonate", "n_len", "eco_pypi"]


def name_vec(eco: str, name: str) -> dict:
    import math
    nf, _ = name_features(eco, name)
    nf["n_len"] = math.log1p(nf["n_len"])
    nf["eco_pypi"] = float(eco == "PyPI")
    return nf


def evaluate(name: str, ps: list, labels: list, note: str = "") -> dict:
    items = [Item(f"c{i}", 0, y, 10**18, release=f"r{i}") for i, y in enumerate(labels)]
    answers = [Answer(f"c{i}", name, p, 1) for i, p in enumerate(ps)]
    m = score_round(items, answers, [name]).miners[name].metrics()
    return {"name": name, "note": note, "skill": round(m["skill"], 4),
            "roc_auc": None if len(set(ps)) == 1 else round(auc(ps, labels), 4),
            "precision": m["precision"], "recall": m["recall"], "false_positive_rate": m["false_positive_rate"],
            "live_weight": "0 (replay pays nothing)"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="bittensor-2025-2026")
    ap.add_argument("--no-reveal", action="store_true")
    a = ap.parse_args()

    sealed = HOME / "replay" / f"{a.set}.sealed.json"
    manifest_path = REPO / "docs" / "replay" / f"{a.set}.manifest.json"
    manifest = json.loads(manifest_path.read_text())
    d, items = load_sealed(sealed)
    labels = [it.label for it in items]
    base = sum(labels) / len(labels)
    replay_names = {it.release.name.lower() for it in items}

    rows = []
    for f in (HOME / "train" / "dataset.jsonl", HOME / "train" / "dataset_neg.jsonl"):
        if f.exists():
            rows += [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
    train = [r for r in rows if r["name"].lower() not in replay_names]
    model = fit([{k: r["features"].get(k, 0.0) for k in NAME_KEYS} for r in train], [r["label"] for r in train],
                epochs=300)
    p_name = [model.predict(name_vec(it.release.ecosystem, it.release.name), prior=base) for it in items]

    client = httpx.Client(timeout=30)
    def lookup(it) -> float:
        for attempt in range(8):  # transient DNS or network trouble is retried, never read as "safe"
            try:
                return 0.99 if query_api(it.release.ecosystem, it.release.name, it.release.version, client) else 0.01
            except Exception as e:
                last = e
                time.sleep(min(30, 2 ** attempt))
        raise SystemExit(f"OSV lookup failed for {it.release.key()}: {last}")

    p_osv = [lookup(it) for it in items]

    strategies = [
        evaluate("base-rate", [base] * len(items), labels, "best constant guess; the reference every miner is measured against"),
        evaluate("always-flag", [1.0] * len(items), labels, "spammer"),
        evaluate("always-safe", [0.0] * len(items), labels, "lazy"),
        evaluate("name-only", p_name, labels, f"logistic model on name features, trained on {len(train)} npm rows, replay names excluded"),
        evaluate("osv-lookup", p_osv, labels, "reads the answer from OSV; only possible after the fact"),
    ]
    out = {
        "set_id": a.set, "items": len(items), "positives": sum(labels), "base_rate": round(base, 4),
        "strategies": strategies,
        "note": ("This set is made of PyPI names (Bittensor-themed OpenSSF advisories and benign neighbours) with no artifacts, "
                 "so only name-level signals are available, and the name-only model is trained on npm names, so this is a weak "
                 "transfer test, not a measure of PyPI detection. The code-level detector is described in docs/DETECTOR.md. "
                 "The lookup row shows why replay pays nothing: perfect after the fact, useless on a new release."),
    }
    if not a.no_reveal:
        key_labels = {it.release.key(): {"label": it.label, "sources": it.sources} for it in items}
        full = {it.release.key(): {"label": it.label, "label_ns": it.label_ns, "sources": it.sources} for it in items}
        if not verify_reveal(manifest, d["salt"], full):
            raise SystemExit("revealed labels do not match the published commitment")
        out["labels"] = key_labels
        out["reveal"] = {"salt": d["salt"], "commitment": manifest["commitment"],
                         "labels_full": {k: {"label": v["label"], "label_ns": v["label_ns"], "sources": v["sources"]} for k, v in full.items()}}
    (REPO / "docs" / "replay" / f"{a.set}.results.json").write_text(json.dumps(out, indent=1))
    for s in strategies:
        print(f"{s['name']:12} skill {s['skill']:+.3f}  auc {s['roc_auc']}  prec {s['precision']}  rec {s['recall']}  fpr {s['false_positive_rate']}")


if __name__ == "__main__":
    main()
