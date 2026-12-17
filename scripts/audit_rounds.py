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
* the ledger chain is intact and carries each round's scores, and every answer in it is signed
  by the miner it is credited to, over the challenge id (which includes a synthetic challenge's
  label commitment);
* synthetic challenges: the label commitment was appended before the challenge and is the one
  inside the challenge id the miners signed; the revealed label and salt hash back to it; the
  reveal comes after the deadline and after every counted answer; every commitment was either
  revealed or voided in the open; and any artifact still on disk has the committed hash.

Exit code 1 if anything does not hold.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

from subnet.protocol.ledger import Ledger, verify_chain
from subnet.protocol.models import Challenge, sealed_commitment
from subnet.scoring.engine import Params
from subnet.validator import gating, settlement
from subnet.validator.store import Store

TOLERANCE = 1e-9
REVEAL_WITHIN_NS = 3600 * 1_000_000_000      # an unrevealed commitment older than this looks like cherry-picking


def audit_seals(store: Store, ledger: Ledger, data_dir: Path, *, say=print, now_ns=None) -> list[str]:
    bad: list[str] = []
    now_ns = now_ns or time.time_ns()
    commits, challenges, predictions, reveals, voids = {}, {}, {}, {}, set()
    for e in ledger.entries():
        b = e.body
        if e.kind == "commit":
            if b["key"] in commits:
                bad.append(f"{b['key']}: committed twice")
            commits.setdefault(b["key"], e)
        elif e.kind == "challenge" and b["challenge"].get("synthetic"):
            ch = Challenge.model_validate(b["challenge"])
            challenges[ch.challenge_id] = (e, ch)
        elif e.kind == "prediction":
            predictions.setdefault(b["challenge_id"], []).append(e)
        elif e.kind == "reveal":
            if b["key"] in reveals:
                bad.append(f"{b['key']}: revealed twice")
            reveals.setdefault(b["key"], e)
        elif e.kind == "void":
            voids.add(b["challenge_id"])
    if not commits and not challenges:
        return bad
    voided_keys = set()
    for cid, (e, ch) in challenges.items():
        key = ch.release.key()
        c = commits.get(key)
        if cid in voids:
            voided_keys.add(key)
        if ch.expected_id() != cid:
            bad.append(f"{key}: the challenge id does not cover its contents")
        if not c or c.seq >= e.seq:
            bad.append(f"{key}: challenged without an earlier commitment")
        elif (c.body["commitment"], c.body["artifact_sha256"]) != (ch.synthetic.commitment, ch.synthetic.artifact_sha256):
            bad.append(f"{key}: the challenge carries a different commitment from the ledger's")
        r = reveals.get(key)
        if not r:
            continue
        if r.ts_ns <= ch.deadline_ns:
            bad.append(f"{key}: label revealed before the deadline")
        if any(p.seq > r.seq for p in predictions.get(cid, [])):
            bad.append(f"{key}: an answer was recorded after the label was revealed")
    positives = 0
    for key, r in reveals.items():
        c = commits.get(key)
        b = r.body
        positives += b["label"]
        if not c or sealed_commitment(key=key, label=b["label"], artifact_sha256=b["artifact_sha256"],
                                      template=b["template"], salt=b["salt"]) != c.body["commitment"]:
            bad.append(f"{key}: the revealed label does not match its commitment")
        row = store.one("SELECT label FROM items WHERE key=?", (key,))
        if not row or row["label"] != b["label"]:
            bad.append(f"{key}: the label used for scoring is not the revealed one")
    for key, c in commits.items():
        if key not in reveals and key not in voided_keys and now_ns - c.ts_ns > REVEAL_WITHIN_NS:
            bad.append(f"{key}: committed over an hour ago and never revealed")
        path = data_dir / "artifacts" / f"{c.body['artifact_sha256']}.tgz"
        if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() != c.body["artifact_sha256"]:
            bad.append(f"{key}: the stored artifact is not the committed one")
    void_synth = sum(1 for cid in challenges if cid in voids)
    if void_synth > max(3, 0.05 * len(challenges)):    # a validator that knows the labels could drop what hurts it
        bad.append(f"{void_synth} of {len(challenges)} synthetic challenges were voided: too many to be interruptions")
    say(f"sealed labels: {len(commits)} committed, {len(reveals)} revealed ({positives} malicious), "
        f"{void_synth} synthetic challenges voided")
    return bad


def unledgered_answers(store: Store, ledger: Ledger, ids: list[str]) -> int:
    """Stored answers to these challenges that do not match the ledger entry they claim."""
    n = 0
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        for a in store.rows(f"SELECT * FROM answers WHERE challenge_id IN ({','.join('?' * len(part))})", tuple(part)):
            e = ledger.get(a["ledger_seq"]) if a["ledger_seq"] is not None else None
            same = e is not None and e.kind == "prediction" and e.body["challenge_id"] == a["challenge_id"] \
                and e.body["miner_hotkey"] == a["miner_hotkey"] and e.body["received_ns"] == a["received_ns"] \
                and e.body["abstain"] == bool(a["abstain"]) \
                and (a["abstain"] or abs(e.body["p_ppm"] / 1e6 - a["p"]) <= 1e-6)
            n += not same
    return n


def audit_gate(store: Store, ledger: Ledger, params: Params, aside: dict[str, int], *, say=print) -> list[str]:
    """Run every evaluation of the real-world gate again and compare it with what the ledger says."""
    bad: list[str] = []
    n = 0
    for e in ledger.entries():
        if e.kind != "gate":
            continue
        n += 1
        looked: list[str] = []
        again = gating.replay(store, ledger, params, e.body, e.seq, {k for k, s in aside.items() if s < e.seq}, looked)
        if (wrong := unledgered_answers(store, ledger, looked)):
            bad.append(f"gate at seq {e.seq}: {wrong} answers do not match their ledger entry")
        if again["releases"] != e.body["releases"] or again["positives"] != e.body["positives"]:
            bad.append(f"gate at seq {e.seq}: the window recomputed differs "
                       f"({again['releases']} releases, {len(again['positives'])} malicious)")
        for hk in sorted(set(again["miners"]) | set(e.body["miners"])):
            was, now = e.body["miners"].get(hk), again["miners"].get(hk)
            same = was and now and (was["positives"], was["passed"]) == (now["positives"], now["passed"]) and all(
                (was[f] is None) == (now[f] is None) and (was[f] is None or abs(was[f] - now[f]) <= 1)
                for f in ("auc_ppm", "p_ppb", "originality_ppm"))
            if not same:
                bad.append(f"gate at seq {e.seq}: {hk[:10]} recorded {was}, recomputed {now}")
        for r in store.rows("SELECT hotkey, passed FROM gate WHERE ledger_seq=?", (e.seq,)):
            if bool(r["passed"]) != bool(e.body["miners"].get(r["hotkey"], {}).get("passed")):
                bad.append(f"gate at seq {e.seq}: the database and the ledger disagree on {r['hotkey'][:10]}")
    unlisted = {r["ledger_seq"] for r in store.rows("SELECT DISTINCT ledger_seq FROM gate")} - {
        e.seq for e in ledger.entries() if e.kind == "gate"}
    if unlisted:
        bad.append(f"{len(unlisted)} gate evaluations in the database are not in the ledger")
    say(f"{n} evaluations of the real-world gate recomputed")
    return bad


def params_of(store: Store) -> Params:
    saved = (store.get("config") or {}).get("params") or {}
    return Params.from_config(saved)


def audit(data_dir: Path, *, say=print, signatures: bool = False, now_ns: int | None = None) -> list[str]:
    """Returns the violations found (empty when the audit passes). ``now_ns`` is the time the data is read as of."""
    store = Store(data_dir / "validator.sqlite")
    ledger = Ledger(data_dir / "ledger.sqlite")
    params = params_of(store)
    bad: list[str] = []
    bad += audit_seals(store, ledger, data_dir, say=say, now_ns=now_ns)
    voided = {r["challenge_id"] for r in store.rows("SELECT challenge_id FROM challenges WHERE answers=-2")}
    logged = {e.body["challenge_id"] for e in ledger.entries() if e.kind == "void"}
    if voided != logged:
        bad.append(f"{len(voided ^ logged)} challenges are voided in the database or the ledger but not both")
    aside: dict[str, int] = {}                 # releases with nothing to run, by the entry that first said so
    for e in ledger.entries():
        if e.kind == "excluded":
            aside.setdefault(e.body["key"], e.seq)
    listed = {r["key"] for r in store.rows("SELECT key FROM excluded")}
    if listed != set(aside):
        bad.append(f"{len(listed ^ set(aside))} releases are set aside in the database or the ledger but not both")
    say(f"{len(aside)} releases with nothing to run are set aside and in no round")
    bad += audit_gate(store, ledger, params, aside, say=say)
    rounds = store.rows("SELECT * FROM rounds ORDER BY round_id")
    if not rounds:
        say("no closed round yet; nothing else to audit")
        return bad
    chain = verify_chain(ledger.entries(), check_signatures=signatures)
    if not chain.ok:
        bad.append(f"ledger chain: {chain.error} at seq {chain.bad_seq}")

    def check_stage(rid, stage, releases, stored, n_positives, pool, rule):
        of_round = settlement.rule_params(settlement.pool_params(params, pool), rule)
        items, res, positives, skipped = settlement._score(store, ledger, of_round, releases)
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
        mismatched = unledgered_answers(store, ledger, [i.challenge_id for i in items])
        if mismatched:
            bad.append(f"round {rid} {stage}: {mismatched} counted answers do not match their ledger entry")
        say(f"  {stage:11} {len(items)} challenges, {positives} malicious releases, "
            f"{skipped['challenged_after_label']} challenges dropped as issued after the label")

    events = []
    for r in rounds:
        rid = r["round_id"]
        pool = r["pool"] or "real"
        say(f"\nround {rid} ({pool}): " + ("sealed labels" if pool == "synthetic"
                                            else "settled" if r["final_ns"] else "provisional, not yet settled"))
        releases = store.rows("SELECT key, label, label_ns, final_label, final_label_ns, published_ns FROM items "
                              "WHERE round_id=?", (rid,))
        provisional = json.loads(r["result"])
        scored_anyway = [x["key"] for x in releases
                         if x["key"] in aside and r["ledger_seq"] is not None and aside[x["key"]] < r["ledger_seq"]]
        if scored_anyway:
            bad.append(f"round {rid}: {len(scored_anyway)} releases were scored after being set aside")
        check_stage(rid, "provisional", [{"key": x["key"], "label": x["label"], "label_ns": x["label_ns"]} for x in releases],
                    provisional, r["n_positives"], pool, r["rule"])
        events.append((r["closed_ns"], 0, rid, "close", provisional, pool))
        entry = ledger.get(r["ledger_seq"]) if r["ledger_seq"] is not None else None
        if not entry or entry.kind != "round" or entry.body["round_id"] != rid:
            bad.append(f"round {rid}: provisional scores are not in the ledger")
        elif entry.body.get("rule") not in (None, r["rule"]):       # entries before 14 December do not name it
            bad.append(f"round {rid}: scored by another rule than the ledger says")
        if not r["final_ns"]:
            continue
        final = json.loads(r["final_result"])
        check_stage(rid, "final", [{"key": x["key"], "label": x["final_label"], "label_ns": x["final_label_ns"]}
                                   for x in releases], final, r["final_n_positives"], pool, r["rule"])
        for x in releases:
            if x["label"] == 1 and x["final_label"] == 1 and x["final_label_ns"] > x["label_ns"]:
                bad.append(f"round {rid}: {x['key']} got a later label time at day 7")
            if x["label"] != x["final_label"]:
                say(f"  label changed: {x['key']} {x['label']} -> {x['final_label']} "
                    f"({(x['final_label_ns'] - x['published_ns']) / 3.6e12:.1f} h after publication)")
        events.append((r["final_ns"], 1, rid, "settle", final, pool))
        entry = ledger.get(r["final_ledger_seq"]) if r["final_ledger_seq"] is not None else None
        if not entry or entry.kind != "settlement" or entry.body["round_id"] != rid:
            bad.append(f"round {rid}: final scores are not in the ledger")

    ema: dict[tuple[str, str], float] = {}
    for _, _, _, kind, result, pool in sorted(events, key=lambda e: e[:3]):
        for m, v in result.items():
            if kind == "close":
                ema[pool, m] = (1 - params.ema_alpha) * ema.get((pool, m), 0.0) + params.ema_alpha * v["skill"]
            elif (pool, m) in ema:
                ema[pool, m] = settlement.corrected(ema[pool, m], v["provisional_skill"], v["skill"], params.ema_alpha)
    held = {pool: settlement.miner_states(store, pool) for pool in settlement.POOLS}
    for (pool, m), value in ema.items():
        if m not in held[pool] or abs(held[pool][m].ema - value) > TOLERANCE:
            bad.append(f"{m[:10]}: {pool} moving average {held[pool][m].ema if m in held[pool] else None} held, "
                       f"{value:+.9f} replayed")
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=str(Path.home() / ".wardmoth" / "testnet" / "validator"))
    ap.add_argument("--as-of-last-entry", action="store_true",
                    help="read a recorded run as it stood at its last ledger entry (a label not yet revealed then is not late)")
    a = ap.parse_args()
    data = Path(a.data_dir)
    if not (data / "validator.sqlite").exists():
        print(f"no validator database in {data}")
        return 2
    now_ns = None
    if a.as_of_last_entry:
        last = Ledger(data / "ledger.sqlite")
        now_ns = last.get(last.head()[0]).ts_ns
    bad = audit(data, signatures=True, now_ns=now_ns)        # every answer must carry its miner's signature
    print("\nOK: all checks hold" if not bad else "\nVIOLATIONS:\n  " + "\n  ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
