"""Score a recorded run whose rounds had not closed when it was stopped.

    python -m scripts.score_recorded --data-dir <copy of a validator data dir>

Uses the validator's own labelling and round code: it syncs the advisory index, labels every
release that is past its window, and closes every round that can close. The answers are the
ones miners signed while the run was live; only the labels and the scoring happen now, so
commit-before-label applies unchanged. No chain is needed and no weights are set. Run it on
a copy: it writes to the directory.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

from groundtruth.labeler import Labeler
from groundtruth.osv import AdvisoryStore
from subnet.config import FINAL_HOURS, PROVISIONAL_HOURS
from subnet.protocol.ledger import Ledger
from subnet.scoring.engine import Params
from subnet.validator import settlement
from subnet.validator.main import Validator
from subnet.validator.store import Store


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True, type=Path)
    a = ap.parse_args()
    logging.basicConfig(level=logging.WARNING)
    store, ledger = Store(a.data_dir / "validator.sqlite"), Ledger(a.data_dir / "ledger.sqlite")
    advisories = AdvisoryStore(a.data_dir / "advisories.sqlite")
    maturity, final = PROVISIONAL_HOURS * 3600, FINAL_HOURS * 3600
    cfg = SimpleNamespace(seed_osv_hours=72, final_s=final)
    me = SimpleNamespace(store=store, ledger=ledger, advisories=advisories, cfg=cfg,
                         labeler=Labeler(advisories, maturity), final_labeler=Labeler(advisories, final))
    print("labels added or changed:", Validator.label_pass(me))
    net = store.get("network")
    uid_of = {n["hotkey"]: n["uid"] for n in net["neurons"]}
    while (rid := settlement.close_round(store, ledger, Params(), uid_of=uid_of, owner_uid=net["owner_uid"],
                                         provisional_s=maturity)) is not None:
        r = store.one("SELECT n_items, n_positives FROM rounds WHERE round_id=?", (rid,))
        print(f"round {rid}: {r['n_items']} releases, {r['n_positives']} malicious")
    for hotkey, s in sorted(settlement.miner_states(store).items(), key=lambda kv: -kv[1].ema):
        model = store.one("SELECT model FROM answers WHERE miner_hotkey=? ORDER BY received_ns DESC LIMIT 1", (hotkey,))
        print(f"  uid {uid_of.get(hotkey)} {model['model']:28} average {s.ema:+.4f} over {s.rounds} round(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
