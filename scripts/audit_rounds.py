"""Audit every closed round of a validator, at both settlement stages.

    python -m scripts.audit_rounds [--data-dir ~/.wardmoth/testnet/validator]

For each round, from the validator's own database and ledger:

* commit-before-label: every challenge that counted was issued strictly before the label's own
  timestamp, at the provisional stage and again with the final labels;
* a release already positive at 12 hours never gets a later label time at day 7;
* the stored provisional and final scores reproduce from the stored labels and answers;
* every counted answer matches its ledger entry;
* replaying each round's scores, then each settlement's correction of
  ``ema_alpha * (final - provisional)``, gives the moving averages the validator holds;
* the ledger chain is intact and carries each round's scores.

Exit code 1 if anything does not hold.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from subnet.protocol.ledger import Ledger, verify_chain
from subnet.scoring.engine import Params
from subnet.validator import settlement
from subnet.validator.store import Store

TOLERANCE = 1e-9


def params_of(store: Store) -> Params:
    saved = (store.get("config") or {}).get("params") or {}
    return Params(**{k: tuple(v) if isinstance(v, list) else v for k, v in saved.items()})


def audit(data_dir: Path, *, say=print) -> list[str]:
    """Returns the violations found (empty when the audit passes)."""
    store = Store(data_dir / "validator.sqlite")
    ledger = Ledger(data_dir / "ledger.sqlite")
    params = params_of(store)
    bad: list[str] = []
    rounds = store.rows("SELECT * FROM rounds ORDER BY round_id")
    if not rounds:
        say("no closed round yet; nothing to audit")
        return bad
    chain = verify_chain(ledger.entries(), check_signatures=False)
    if not chain.ok:
        bad.append(f"ledger chain: {chain.error} at seq {chain.bad_seq}")

    def check_stage(rid, stage, releases, stored, n_positives):
        items, res, positives, skipped = settlement._score(store, ledger, params, releases)
        issued = {r["challenge_id"]: r["issued_ns"] for r in store.rows("SELECT challenge_id, issued_ns FROM challenges")}
        late = [i for i in items if issued[i.challenge_id] >= i.label_ns]
        if late:
            bad.append(f"round {rid} {stage}: {len(late)} counted challenges were issued at or after their label")
        if positives != n_positives:
            bad.append(f"round {rid} {stage}: {positives} malicious releases recomputed, {n_positives} stored")
        for m, v in stored.items():
            got = res.miners[m].skill if m in res.miners else 0.0
            if abs(got - v["skill"]) > TOLERANCE:
                bad.append(f"round {rid} {stage}: {m[:10]} score {v['skill']:+.6f} stored, {got:+.6f} recomputed")
        ids = [i.challenge_id for i in items]
        mismatched = 0
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            for a in store.rows(f"SELECT * FROM answers WHERE challenge_id IN ({','.join('?' * len(part))})", tuple(part)):
                e = ledger.get(a["ledger_seq"]) if a["ledger_seq"] is not None else None
                same = e is not None and e.kind == "prediction" and e.body["challenge_id"] == a["challenge_id"] \
                    and e.body["miner_hotkey"] == a["miner_hotkey"] and e.body["received_ns"] == a["received_ns"] \
                    and e.body["abstain"] == bool(a["abstain"]) \
                    and (a["abstain"] or abs(e.body["p_ppm"] / 1e6 - a["p"]) <= 1e-6)
                mismatched += not same
        if mismatched:
            bad.append(f"round {rid} {stage}: {mismatched} counted answers do not match their ledger entry")
        say(f"  {stage:11} {len(items)} challenges, {positives} malicious releases, "
            f"{skipped['challenged_after_label']} challenges dropped as issued after the label")

    events = []
    for r in rounds:
        rid = r["round_id"]
        say(f"\nround {rid}: {'settled' if r['final_ns'] else 'provisional, not yet settled'}")
        releases = store.rows("SELECT key, label, label_ns, final_label, final_label_ns, published_ns FROM items "
                              "WHERE round_id=?", (rid,))
        provisional = json.loads(r["result"])
        check_stage(rid, "provisional", [{"key": x["key"], "label": x["label"], "label_ns": x["label_ns"]} for x in releases],
                    provisional, r["n_positives"])
        events.append((r["closed_ns"], 0, rid, "close", provisional))
        entry = ledger.get(r["ledger_seq"]) if r["ledger_seq"] is not None else None
        if not entry or entry.kind != "round" or entry.body["round_id"] != rid:
            bad.append(f"round {rid}: provisional scores are not in the ledger")
        if not r["final_ns"]:
            continue
        final = json.loads(r["final_result"])
        check_stage(rid, "final", [{"key": x["key"], "label": x["final_label"], "label_ns": x["final_label_ns"]}
                                   for x in releases], final, r["final_n_positives"])
        for x in releases:
            if x["label"] == 1 and x["final_label"] == 1 and x["final_label_ns"] > x["label_ns"]:
                bad.append(f"round {rid}: {x['key']} got a later label time at day 7")
            if x["label"] != x["final_label"]:
                say(f"  label changed: {x['key']} {x['label']} -> {x['final_label']} "
                    f"({(x['final_label_ns'] - x['published_ns']) / 3.6e12:.1f} h after publication)")
        events.append((r["final_ns"], 1, rid, "settle", final))
        entry = ledger.get(r["final_ledger_seq"]) if r["final_ledger_seq"] is not None else None
        if not entry or entry.kind != "settlement" or entry.body["round_id"] != rid:
            bad.append(f"round {rid}: final scores are not in the ledger")

    ema: dict[str, float] = {}
    for _, _, _, kind, result in sorted(events, key=lambda e: e[:3]):
        for m, v in result.items():
            if kind == "close":
                ema[m] = (1 - params.ema_alpha) * ema.get(m, 0.0) + params.ema_alpha * v["skill"]
            elif m in ema:
                ema[m] += params.ema_alpha * (v["skill"] - v["provisional_skill"])
    held = settlement.miner_states(store)
    for m, value in ema.items():
        if m not in held or abs(held[m].ema - value) > TOLERANCE:
            bad.append(f"{m[:10]}: moving average {held[m].ema if m in held else None} held, {value:+.9f} replayed")
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=str(Path.home() / ".wardmoth" / "testnet" / "validator"))
    a = ap.parse_args()
    data = Path(a.data_dir)
    if not (data / "validator.sqlite").exists():
        print(f"no validator database in {data}")
        return 2
    bad = audit(data)
    print("\nOK: all checks hold" if not bad else "\nVIOLATIONS:\n  " + "\n  ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
