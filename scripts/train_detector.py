"""Train the honest miner's model and write held-out metrics.

Input:  $WARDMOTH_HOME/train/dataset.jsonl (scripts/build_training_set.py)
Output: subnet/miner/data/model.json, docs/DETECTOR_METRICS.json, a summary on stdout

Two held-out evaluations, both strictly out-of-sample:
  * time split: within each class, the newest 25% of releases are test, the rest train;
  * family split: whole name families (e.g. every "*-baileys" clone) are held out, so the
    test set contains no campaign the model has seen.
Metrics are computed on the test rows only. Precision is also reported at the live base
rate, since the test mix is far richer in malware than a registry feed.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import random
import re
import sys
from pathlib import Path

from subnet.miner.model import fit
from subnet.scoring.engine import Answer, Item, score_round

HOME = Path(os.environ.get("WARDMOTH_HOME", Path.home() / ".wardmoth"))
REPO = Path(__file__).resolve().parents[1]


def family(name: str) -> str:
    bare = name.split("/", 1)[-1].lower()
    toks = [t for t in re.split(r"[-_.]+", bare) if t and not t.isdigit()]
    return max(toks, key=len) if toks else bare


def auc(scores, labels):
    pairs = sorted(zip(scores, labels))
    rank_sum, i, n = 0.0, 0, len(pairs)
    while i < n:
        j = i
        while j < n and pairs[j][0] == pairs[i][0]:
            j += 1
        avg = (i + j + 1) / 2
        rank_sum += avg * sum(l for _, l in pairs[i:j])
        i = j
    p = sum(labels)
    q = n - p
    return (rank_sum - p * (p + 1) / 2) / (p * q) if p and q else float("nan")


def avg_precision(scores, labels):
    order = sorted(zip(scores, labels), key=lambda t: -t[0])
    tp, ap, P = 0, 0.0, sum(labels)
    for k, (_, l) in enumerate(order, 1):
        if l:
            tp += 1
            ap += tp / k
    return ap / P if P else float("nan")


def at_threshold(probs, labels, t, live_prior):
    tp = sum(1 for p, l in zip(probs, labels) if p >= t and l)
    fp = sum(1 for p, l in zip(probs, labels) if p >= t and not l)
    fn = sum(1 for p, l in zip(probs, labels) if p < t and l)
    tn = sum(1 for p, l in zip(probs, labels) if p < t and not l)
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    prec = tp / (tp + fp) if tp + fp else None
    live = (tpr * live_prior) / (tpr * live_prior + fpr * (1 - live_prior)) if tpr or fpr else None
    return {"threshold": t, "tp": tp, "fp": fp, "fn": fn, "tn": tn, "recall": tpr, "fpr": fpr,
            "precision_test_mix": prec, "precision_at_live_prior": live}


def heuristic(f):
    """Plain red-flag count, as a reference point for the model."""
    keys = ["n_typo", "n_impersonate", "m_install_hooks", "m_hook_runs_code", "c_exfil_host", "c_env_dump",
            "c_secrets", "c_download_exec", "c_raw_ip", "c_pth", "c_setup_suspicious", "c_install_entry_suspicious"]
    return sum(1.0 for k in keys if f.get(k, 0) > 0)


def evaluate(train, test, args):
    m = fit([r["features"] for r in train], [r["label"] for r in train], l2=args.l2, epochs=args.epochs,
            live_prior=args.live_prior)
    y = [r["label"] for r in test]
    test_prior = sum(y) / len(y)
    probs = [m.predict(r["features"], prior=test_prior) for r in test]
    raw = [m.score(r["features"]) for r in test]
    heur = [heuristic(r["features"]) for r in test]
    # Wardmoth skill on the test set (one round, stage 0, every item labelled before commit)
    items = [Item(f"{i:064x}", 0, l, 10) for i, l in enumerate(y)]
    res = score_round(items, [Answer(it.challenge_id, "model", p, 1) for it, p in zip(items, probs)], ["model"])
    out = {
        "train_rows": len(train), "test_rows": len(test), "test_positives": sum(y),
        "roc_auc": auc(raw, y), "average_precision": avg_precision(raw, y),
        "heuristic_roc_auc": auc(heur, y),
        "wardmoth_skill_vs_base_rate": res.miners["model"].skill,
        "by_ecosystem": {},
        "operating_points": [at_threshold(probs, y, t, args.live_prior) for t in (0.5, 0.8, 0.95)],
    }
    for eco in ("npm", "PyPI"):
        idx = [i for i, r in enumerate(test) if r["ecosystem"] == eco]
        ye = [y[i] for i in idx]
        if ye and 0 < sum(ye) < len(ye):
            out["by_ecosystem"][eco] = {"rows": len(idx), "positives": sum(ye),
                                        "roc_auc": auc([raw[i] for i in idx], ye),
                                        "average_precision": avg_precision([raw[i] for i in idx], ye)}
        else:
            out["by_ecosystem"][eco] = {"rows": len(idx), "positives": sum(ye), "note": "one class only: no AUC"}
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=f"{HOME / 'train' / 'dataset.jsonl'},{HOME / 'train' / 'dataset_neg.jsonl'}",
                    help="comma-separated JSONL files")
    ap.add_argument("--pypi-negatives", default=str(HOME / "train" / "dataset_neg_pypi.jsonl"),
                    help="benign PyPI rows, used only for a false-alarm check, never for training")
    ap.add_argument("--l2", type=float, default=2.0)
    ap.add_argument("--epochs", type=int, default=400)
    ap.add_argument("--live-prior", type=float, default=0.0008)
    args = ap.parse_args()
    rows = []
    for path in args.data.split(","):
        if Path(path).exists():
            rows += [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]
    seen, uniq = set(), []
    for r in rows:
        if r["key"] not in seen:
            seen.add(r["key"])
            uniq.append(r)
    # npm is the scored ecosystem. PyPI rows never train the model: with no downloadable PyPI positives,
    # PyPI negatives would only teach it that "PyPI" means benign.
    pypi_rows = [r for r in uniq if r["ecosystem"] != "npm"]
    if Path(args.pypi_negatives).exists():
        pypi_rows += [json.loads(l) for l in Path(args.pypi_negatives).read_text().splitlines() if l.strip()]
    pypi_rows = [r for r in {r["key"]: r for r in pypi_rows}.values() if r["label"] == 0]
    rows = [r for r in uniq if r["ecosystem"] == "npm"]
    pos = [r for r in rows if r["label"] == 1]
    neg = [r for r in rows if r["label"] == 0]
    print(f"rows {len(rows)}: {len(pos)} malicious, {len(neg)} benign")

    def time_split(rs):
        rs = sorted(rs, key=lambda r: r["published_at"])
        k = int(len(rs) * 0.75)
        return rs[:k], rs[k:]

    trp, tep = time_split(pos)
    trn, ten = time_split(neg)
    time_eval = evaluate(trp + trn, tep + ten, args)

    fams = sorted({family(r["name"]) for r in rows})
    rnd = random.Random(7)
    rnd.shuffle(fams)
    held = set(fams[: len(fams) // 4])
    fam_train = [r for r in rows if family(r["name"]) not in held]
    fam_test = [r for r in rows if family(r["name"]) in held]
    fam_eval = evaluate(fam_train, fam_test, args)

    final = fit([r["features"] for r in rows], [r["label"] for r in rows], l2=args.l2, epochs=args.epochs,
                live_prior=args.live_prior)
    comp = {}
    for r in rows:
        k = (r["ecosystem"], r["label"])
        comp[f"{k[0]}:{'malicious' if k[1] else 'benign'}"] = comp.get(f"{k[0]}:{'malicious' if k[1] else 'benign'}", 0) + 1
    final.meta = {
        "trained_on": len(rows), "composition": comp,
        "positives_source": "OSV MAL- advisories, artifact still on the registry",
        "negatives_source": "registry change feeds, published 10-60 days before collection, no advisory",
        "collected": max(r["published_at"] for r in rows)[:10],
        "families": len({family(r['name']) for r in pos}),
    }
    final.save()
    pypi_check = None
    if pypi_rows:
        ps = [final.predict(r["features"]) for r in pypi_rows]
        pypi_check = {"benign_pypi_rows": len(ps),
                      "share_flagged_at_0.5": sum(p >= 0.5 for p in ps) / len(ps),
                      "share_flagged_at_0.8": sum(p >= 0.8 for p in ps) / len(ps),
                      "note": "false-alarm sanity check on benign PyPI releases only. There are no PyPI positives, "
                              "so this is not a measure of PyPI detection."}
    top = sorted(zip(final.features, final.weights), key=lambda t: -abs(t[1]))
    metrics = {"composition": comp, "time_split": time_eval, "family_split": fam_eval,
               "live_prior": args.live_prior, "l2": args.l2, "pypi_false_alarm_check": pypi_check,
               "weights": [{"feature": k, "weight": round(w, 4)} for k, w in top]}
    (REPO / "docs" / "DETECTOR_METRICS.json").write_text(json.dumps(metrics, indent=1))
    for name, ev in (("time split", time_eval), ("family split", fam_eval)):
        print(f"\n== {name}: train {ev['train_rows']} test {ev['test_rows']} ({ev['test_positives']} malicious)")
        print(f"ROC AUC {ev['roc_auc']:.3f}  AP {ev['average_precision']:.3f}  heuristic AUC {ev['heuristic_roc_auc']:.3f}  "
              f"skill {ev['wardmoth_skill_vs_base_rate']:.3f}")
        for eco, e in ev["by_ecosystem"].items():
            print(" ", eco, {k: (round(v, 3) if isinstance(v, float) else v) for k, v in e.items()})
        for op in ev["operating_points"]:
            print("  ", {k: (round(v, 3) if isinstance(v, float) else v) for k, v in op.items()})
    if pypi_check:
        print("\nPyPI false-alarm check (benign only, not a detection measure):", {k: (round(v, 3) if isinstance(v, float) else v) for k, v in pypi_check.items() if k != "note"})
    print("\ntop weights:", [(k, round(w, 2)) for k, w in top[:14]])


if __name__ == "__main__":
    sys.exit(main())
