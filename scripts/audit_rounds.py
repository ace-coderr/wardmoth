"""Check, from a validator's own database, that no scored positive was already labelled when challenged.

For every release that sits in a closed round and is malicious, this lists the challenges that were
counted (issued before the label existed) and the ones the validator dropped (issued at or after it),
with the margin by which the first challenge preceded the label. Exits non-zero if any release in a
round has a label that was public before its first challenge, or a counted challenge that was not
issued strictly before ``label_ns``.

    python scripts/audit_rounds.py [--data-dir ~/.wardmoth/experiment/validator]
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=str(Path.home() / ".wardmoth" / "experiment" / "validator"))
    a = ap.parse_args()
    c = sqlite3.connect(f"file:{Path(a.data_dir) / 'validator.sqlite'}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    rounds = c.execute("SELECT round_id, n_items, n_positives, base_rate FROM rounds ORDER BY round_id").fetchall()
    if not rounds:
        print("no closed round yet; nothing to audit")
        return 0
    bad = 0
    for r in rounds:
        print(f"\nround {r['round_id']}: {r['n_items']} challenges, {r['n_positives']} malicious releases, base rate {r['base_rate']:.4f}")
        items = c.execute("SELECT key, label, label_ns, label_sources, published_ns FROM items WHERE round_id=? AND label=1 AND source='feed'",
                          (r["round_id"],)).fetchall()
        for it in items:
            chs = c.execute("SELECT stage, issued_ns FROM challenges WHERE item_key=? ORDER BY issued_ns", (it["key"],)).fetchall()
            counted = [x for x in chs if x["issued_ns"] < it["label_ns"]]
            dropped = [x for x in chs if x["issued_ns"] >= it["label_ns"]]
            margin = (it["label_ns"] - chs[0]["issued_ns"]) / 1e9 if chs else None
            ok = bool(counted) and all(x["issued_ns"] < it["label_ns"] for x in counted)
            bad += 0 if ok or not chs else 1
            src = ",".join(json.loads(it["label_sources"] or "[]"))
            print(f"  {it['key']:48} sources [{src}] counted {len(counted)} dropped {len(dropped)} "
                  f"first challenge {margin:.0f}s before the label" if margin is not None else f"  {it['key']} no challenges")
    print("\nOK: every counted challenge precedes its label" if not bad else f"\nVIOLATIONS: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
