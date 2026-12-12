"""Named scenario: late-label honest miner vs always-safe miner.

A constructed case, not a measurement. The releases, the advisories and the two miners'
probabilities are made up here; the labelling, scoring, provisional close and final settlement
are the validator's own code.

One malicious release gets its advisory 30 hours after publication, after the provisional
close. The honest miner flagged it. At hour 12 that looks like a false alarm and the miner is
marked down; at day 7 the release is a positive and the miner gets the credit back.

    python -m scripts.scenario_late_label            # print the table
    python -m scripts.scenario_late_label --write    # also write docs/attack-run/late-label.json
"""
from __future__ import annotations

import argparse
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from groundtruth.labeler import Labeler
from groundtruth.osv import AdvisoryStore, parse_advisory
from subnet.config import FINAL_HOURS, PROVISIONAL_HOURS
from subnet.protocol.ledger import Ledger
from subnet.scoring.engine import Params
from subnet.validator import settlement
from subnet.validator.store import Store

NS = 1_000_000_000
HOUR = 3600 * NS
T0 = 1_796_000_000 * NS
HONEST, SAFE = "honest", "always-safe"
P_HONEST_FLAG, P_HONEST_CLEAR, P_SAFE = 0.90, 0.03, 0.0

EARLY = ["quartzlib", "vellumkit", "tangerine"]     # advisory at hour 2
LATE = ["marmoset"]                                 # advisory at hour 30
BENIGN = [f"benign{chr(97 + i // 26)}{chr(97 + i % 26)}" for i in range(56)]


class NoTakedown:
    """Stands in for the npm registry: none of these made-up packages was taken down."""

    def get(self, *a, **k):
        return type("Response", (), {"status_code": 404})()


def key(name: str) -> str:
    return f"npm:{name}@1.0.0"


def advisory(name: str, published_ns: int) -> list:
    at = datetime.fromtimestamp(published_ns / NS, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return parse_advisory({"id": f"MAL-TEST-{name}", "published": at,
                           "affected": [{"package": {"ecosystem": "npm", "name": name}, "versions": ["1.0.0"]}]})


def run(data_dir: Path) -> dict:
    params = Params()
    store = Store(data_dir / "validator.sqlite")
    ledger = Ledger(data_dir / "ledger.sqlite")
    index = AdvisoryStore(data_dir / "advisories.sqlite")
    names = EARLY + LATE + BENIGN
    for name in names:
        store.x("INSERT INTO items(key, ecosystem, name, version, published_ns, first_seen_ns, release, first_publish, source) "
                "VALUES (?,?,?,?,?,?,?,?,?)", (key(name), "npm", name, "1.0.0", T0, T0, "{}", 1, "feed"))
        cid = f"c-{name}"
        entry = ledger.append("challenge", {"challenge": {"challenge_id": cid, "stage": 0, "release":
                              {"ecosystem": "npm", "name": name, "version": "1.0.0"}}, "asked": [SAFE, HONEST]},
                              ts_ns=T0 + 60 * NS)
        store.x("INSERT INTO challenges VALUES (?,?,?,?,?,?,?,?)",
                (cid, key(name), 0, T0 + 60 * NS, T0 + 120 * NS, entry.seq, 2, 2))
        malicious = name in EARLY or name in LATE
        for miner, p in ((HONEST, P_HONEST_FLAG if malicious else P_HONEST_CLEAR), (SAFE, P_SAFE)):
            said = ledger.append("prediction", {"challenge_id": cid, "miner_hotkey": miner, "abstain": False,
                                                "p_ppm": int(round(p * 1e6)), "received_ns": T0 + 90 * NS},
                                 ts_ns=T0 + 90 * NS)
            store.x("INSERT INTO answers(challenge_id, miner_hotkey, p, abstain, received_ns, ledger_seq) "
                    "VALUES (?,?,?,?,?,?)", (cid, miner, p, 0, T0 + 90 * NS, said.seq))

    def label(labeler: Labeler, now_ns: int) -> None:
        for name in names:
            lab = labeler.label(ecosystem="npm", name=name, version="1.0.0", published_ns=T0, now_ns=now_ns)
            store.x("UPDATE items SET label=?, label_ns=?, label_sources=? WHERE key=?",
                    (lab.label, lab.label_ns, json.dumps(lab.sources), key(name)))

    # hour 12: only the early advisories exist
    at_provisional = T0 + PROVISIONAL_HOURS * HOUR + NS
    for name in EARLY:
        index.upsert(advisory(name, T0 + 2 * HOUR))
    label(Labeler(index, PROVISIONAL_HOURS * 3600, client=NoTakedown()), at_provisional)
    rid = settlement.close_round(store, ledger, params, uid_of={HONEST: 1, SAFE: 2}, owner_uid=0,
                                 provisional_s=PROVISIONAL_HOURS * 3600, now_ns=at_provisional)
    states_before = settlement.miner_states(store)

    # hour 30: the late advisory is published; day 7: settlement
    for name in LATE:
        index.upsert(advisory(name, T0 + 30 * HOUR))
    at_final = T0 + FINAL_HOURS * HOUR + NS
    settled = settlement.settle_rounds(store, ledger, Labeler(index, FINAL_HOURS * 3600, client=NoTakedown()), params,
                                       final_s=FINAL_HOURS * 3600, synced_ns=at_final, now_ns=at_final)

    row = store.one("SELECT * FROM rounds WHERE round_id=?", (rid,))
    provisional, final = json.loads(row["result"]), json.loads(row["final_result"])
    states_after = settlement.miner_states(store)
    miners = {m: {"provisional_skill": provisional[m]["skill"], "final_skill": final[m]["skill"],
                  "provisional_false_positives": provisional[m]["fp"], "final_false_positives": final[m]["fp"],
                  "provisional_true_positives": provisional[m]["tp"], "final_true_positives": final[m]["tp"],
                  "provisional_false_negatives": provisional[m]["fn"], "final_false_negatives": final[m]["fn"],
                  "ema_after_provisional": states_before[m].ema, "ema_after_final": states_after[m].ema,
                  "rounds_counted": states_after[m].rounds}
              for m in (HONEST, SAFE)}
    return {"scenario": "late-label honest miner vs always-safe miner", "constructed": True,
            "note": "Made-up releases and probabilities, scored by the validator's own settlement code. Not a measurement.",
            "releases": len(names), "malicious_at_12h": row["n_positives"], "malicious_at_day_7": row["final_n_positives"],
            "labels_changed": row["final_changed"], "settled_rounds": settled, "miners": miners,
            "ledger_kinds": [e.kind for e in ledger.entries() if e.kind not in ("challenge", "prediction")]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as d:
        out = run(Path(d))
    print(f"{out['scenario']} (constructed)\n{out['releases']} releases, {out['malicious_at_12h']} malicious at 12 h, "
          f"{out['malicious_at_day_7']} at day 7")
    print(f"{'miner':12} {'skill 12h':>10} {'skill day 7':>12} {'EMA 12h':>9} {'EMA day 7':>10}")
    for m, v in out["miners"].items():
        print(f"{m:12} {v['provisional_skill']:+10.3f} {v['final_skill']:+12.3f} "
              f"{v['ema_after_provisional']:+9.3f} {v['ema_after_final']:+10.3f}")
    if a.write:
        path = Path(__file__).resolve().parent.parent / "docs" / "attack-run" / "late-label.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
        print("wrote", path)


if __name__ == "__main__":
    main()
