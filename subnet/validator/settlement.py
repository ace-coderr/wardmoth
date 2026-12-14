"""Two-stage settlement of scoring rounds.

1. Provisional close. Once a release is PROVISIONAL_HOURS old it has a provisional label and can
   join a round. The round is scored as soon as it is large enough, with what is known then, and
   each miner's EMA takes the score.
2. Final settlement. Once every release in that round is FINAL_HOURS old, each one is labelled
   again with everything that has arrived by then, the whole round is scored again (same
   challenges, same answers, same family cap) and each miner's EMA is moved by
   ``ema_alpha * (final - provisional)``.

The correction is applied with the weight of a new round, not with the weight the old round still
has inside the EMA. By day 7 that old weight has decayed to almost nothing, so a decayed
correction would leave a miner who caught a late-labelled release with no credit at all.

The commit-before-label rule is the same in both stages: a challenge issued, or an answer
received, at or after the label's own timestamp does not count.
"""
from __future__ import annotations

import json
import logging
import time
from contextlib import contextmanager
from dataclasses import replace
from typing import Optional

from groundtruth.labeler import Labeler
from subnet.protocol.ledger import Ledger
from subnet.scoring.engine import Answer, MinerState, Params, score_round, update_states, weights
from subnet.scoring.rounds import build_items

from .store import Store

log = logging.getLogger("wardmoth.settlement")
NS = 1_000_000_000


def _ppm(x: float) -> int:
    return int(round(x * 1_000_000))


@contextmanager
def transaction(store: Store):
    """All or nothing: a crash must never apply a score to the EMA twice."""
    with store.lock:
        store.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            store.db.execute("ROLLBACK")
            raise
        store.db.execute("COMMIT")


# each pool keeps its own moving average; rounds are numbered across both
POOLS = {"real": ("feed", "miner_state"), "synthetic": ("synthetic", "miner_state_synthetic")}


def rule_params(params: Params, rule: str) -> Params:
    """A round is recomputed under the rules it was closed with. ``rule`` is whose earlier answers
    counted against originality, with "+answered" once each miner was compared with the best constant
    over its own items. Rounds closed before 14 December lack it: they used the whole round's base
    rate and had no lower limit on the share of a round a miner was sent."""
    originality, _, baseline = (rule or "all").partition("+")
    if baseline == "answered":
        return replace(params, originality_against=originality, baseline_over="answered")
    return replace(params, originality_against=originality, baseline_over="round", min_sent=0.0)


def rule_of(params: Params) -> str:
    return f"{params.originality_against}+{params.baseline_over}"


def corrected(average: float, provisional: float, final: float, alpha: float) -> float:
    """A moving average once day 7 replaces a round's provisional score. A correction from a very
    bad score to a less bad one must not turn an average positive: a round whose final score is not
    positive can never create real-world pay."""
    new = average + alpha * (final - provisional)
    return min(new, max(average, 0.0)) if final <= 0 else new


def pool_params(params: Params, pool: str) -> Params:
    """Synthetic names are invented and each base release is used once: there are no families to cap."""
    return replace(params, family_cap=10**9) if pool == "synthetic" else params


def miner_states(store: Store, pool: str = "real") -> dict[str, MinerState]:
    return {r["hotkey"]: MinerState(r["ema"], r["rounds"]) for r in store.rows(f"SELECT * FROM {POOLS[pool][1]}")}


def passed_now(store: Store) -> dict[str, float]:
    """The hotkeys that passed the latest evaluation of the real-world gate -> their originality."""
    return {r["hotkey"]: r["originality"] or 0.0 for r in store.rows(
        "SELECT hotkey, originality FROM gate WHERE passed=1 AND at_ns=(SELECT MAX(at_ns) FROM gate)")}


def current_weights(store: Store, params: Params, uid_of: dict[str, int], owner_uid: int) -> dict[int, float]:
    """What the validator submits to the chain."""
    return weights(miner_states(store, "real"), miner_states(store, "synthetic"), uid_of, owner_uid, params,
                   passed_now(store))


def _score(store: Store, ledger: Ledger, params: Params, labelled: list[dict]):
    """Score every challenge of the ``labelled`` releases (dicts with key, label, label_ns)."""
    keys = [r["key"] for r in labelled]
    challenges: list[dict] = []
    for i in range(0, len(keys), 500):
        part = keys[i:i + 500]
        challenges += store.rows("SELECT challenge_id, item_key, stage, issued_ns, ledger_seq FROM challenges "
                                 f"WHERE answers >= 0 AND item_key IN ({','.join('?' * len(part))})", tuple(part))
    challenges.sort(key=lambda c: (c["issued_ns"], c["challenge_id"]))

    def asked_of(seq: int) -> frozenset:
        entry = ledger.get(seq)
        return frozenset(entry.body.get("asked", [])) if entry else frozenset()

    items, asked_all, skipped = build_items(labelled, challenges, asked_of, family_cap=params.family_cap,
                                            scored=params.scored_ecosystems)
    ids = [i.challenge_id for i in items]
    answers = []
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        for a in store.rows(f"SELECT * FROM answers WHERE challenge_id IN ({','.join('?' * len(part))})", tuple(part)):
            answers.append(Answer(a["challenge_id"], a["miner_hotkey"], None if a["abstain"] else a["p"], a["received_ns"]))
    labels = {r["key"]: r["label"] for r in labelled}
    positives = sum(1 for k in {i.release for i in items} if labels[k] == 1)
    return items, score_round(items, answers, sorted(asked_all), params), positives, skipped


def close_round(store: Store, ledger: Ledger, params: Params, *, uid_of: dict[str, int], owner_uid: int,
                provisional_s: float, now_ns: Optional[int] = None, pool: str = "real") -> Optional[int]:
    """Provisional close. A release joins only once its whole provisional window has passed,
    malicious or not, so every round is an unbiased time slice. Returns the round id, or None
    while the open releases do not yet make a round."""
    now_ns = now_ns or time.time_ns()
    source, table = POOLS[pool]
    params = pool_params(params, pool)
    horizon = now_ns - int(provisional_s * NS)
    labelled = store.rows("SELECT key, label, label_ns FROM items WHERE label IS NOT NULL AND round_id IS NULL "
                          "AND source=? AND published_ns <= ? AND key NOT IN (SELECT key FROM excluded)", (source, horizon))
    # cheap test first: the waiting pool can grow to many thousands before it holds enough positives
    scored = tuple(f"{eco}:" for eco in params.scored_ecosystems)
    if sum(1 for r in labelled if r["label"] == 1 and r["key"].startswith(scored)) < params.min_positives:
        return None
    items, res, positives, skipped = _score(store, ledger, params, labelled)
    if len(items) < params.min_items or positives < params.min_positives:
        return None
    with transaction(store):
        states = update_states(miner_states(store, pool), res, params)
        both = {p: (states if p == pool else miner_states(store, p)) for p in POOLS}
        set_to = weights(both["real"], both["synthetic"], uid_of, owner_uid, params, passed_now(store))
        seq, head = ledger.head()
        result = {m: {**r.metrics(), "ema": states[m].ema, "rounds": states[m].rounds, "uid": uid_of.get(m)}
                  for m, r in res.miners.items()}
        rid = store.db.execute(
            "INSERT INTO rounds(closed_ns, n_items, n_releases, n_positives, base_rate, result, weights, ledger_head, pool, rule) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (now_ns, len(items), len({i.release for i in items}), positives, res.base_rate, json.dumps(result),
             json.dumps({str(k): v for k, v in set_to.items()}), f"{seq}:{head}", pool, rule_of(params))).lastrowid
        for hk, s in states.items():
            store.db.execute(f"INSERT OR REPLACE INTO {table} VALUES (?,?,?,?)", (hk, s.ema, s.rounds, uid_of.get(hk)))
        for r in labelled:
            store.db.execute("UPDATE items SET round_id=? WHERE key=?", (rid, r["key"]))
    publish_pending(store, ledger)
    log.info("round %d closed (%s): %d items, %d malicious releases, base rate %.3f; left out: %s", rid,
             "synthetic, sealed labels" if pool == "synthetic" else "provisional", len(items), positives, res.base_rate,
             dict(skipped))
    for m, r in sorted(res.miners.items(), key=lambda t: -t[1].skill):
        log.info("  %s skill %+.3f ema %+.3f rounds %d", m[:10], r.skill, states[m].ema, states[m].rounds)
    return rid


def update_waiting_labels(store: Store, ledger: Ledger, labeler: Labeler, *, final_s: float,
                          now_ns: Optional[int] = None) -> int:
    """A release that has not joined a round yet is scored with what is known when its round closes.
    So one labelled benign at 12 hours becomes malicious if an advisory arrives while it waits.
    ``labeler`` uses the final window. The label keeps the advisory's own timestamp, so
    commit-before-label applies unchanged."""
    now_ns = now_ns or time.time_ns()
    waiting = store.rows("SELECT key, ecosystem, name, version, published_ns FROM items WHERE round_id IS NULL "
                         "AND label=0 AND source='feed' AND published_ns > ?", (now_ns - int(final_s * NS),))
    n = 0
    for it in waiting:
        if not labeler.store.lookup(it["ecosystem"], it["name"], it["version"]):
            continue                      # no advisory: nothing new, and no registry request
        lab = labeler.label(ecosystem=it["ecosystem"], name=it["name"], version=it["version"],
                            published_ns=it["published_ns"], now_ns=now_ns)
        if lab.label != 1:
            continue
        e = ledger.append("label", {"key": it["key"], "label": 1, "label_ns": lab.label_ns, "sources": lab.sources})
        store.x("UPDATE items SET label=1, label_ns=?, label_sources=?, labelled_at_ns=? WHERE key=?",
                (lab.label_ns, json.dumps(lab.sources), e.ts_ns, it["key"]))
        n += 1
    return n


def _final_labels(store: Store, ledger: Ledger, labeler: Labeler, releases: list[dict], now_ns: int) -> bool:
    """Give each release its final label, once. False if some check must be retried later."""
    complete = True
    for it in releases:
        if it["final_label"] is not None:
            continue
        lab = labeler.label(ecosystem=it["ecosystem"], name=it["name"], version=it["version"],
                            published_ns=it["published_ns"], now_ns=now_ns)
        if lab.label is None:
            complete = False
            continue
        label_ns, sources = lab.label_ns, lab.sources
        if lab.label == 1 and it["label"] == 1:
            # already public at the provisional stage: the earlier timestamp stands
            label_ns = min(label_ns, it["label_ns"])
            sources = sorted(set(sources) | set(json.loads(it["label_sources"] or "[]")))
        if lab.label != it["label"] or (lab.label == 1 and label_ns != it["label_ns"]):
            ledger.append("final_label", {"key": it["key"], "label": lab.label, "label_ns": label_ns, "sources": sources,
                                          "provisional_label": it["label"], "provisional_label_ns": it["label_ns"]})
        it.update(final_label=lab.label, final_label_ns=label_ns)
        store.x("UPDATE items SET final_label=?, final_label_ns=?, final_sources=? WHERE key=?",
                (lab.label, label_ns, json.dumps(sources), it["key"]))
    return complete


def settle_rounds(store: Store, ledger: Ledger, labeler: Labeler, params: Params, *, final_s: float,
                  synced_ns: int, now_ns: Optional[int] = None) -> list[int]:
    """Final settlement of every round that is old enough. ``labeler`` must use the final window.
    ``synced_ns`` is when the advisory index was last synced successfully: a round is not settled
    until that is after its final window, so a broken sync cannot freeze late labels out."""
    now_ns = now_ns or time.time_ns()
    settled = []
    # synthetic labels are sealed at creation and never change, so only real-world rounds settle again
    for r in store.rows("SELECT round_id, result, rule FROM rounds WHERE final_ns IS NULL AND pool='real' ORDER BY round_id"):
        rid = r["round_id"]
        releases = store.rows("SELECT key, ecosystem, name, version, published_ns, label, label_ns, label_sources, "
                              "final_label, final_label_ns FROM items WHERE round_id=? ORDER BY key", (rid,))
        if not releases:
            continue
        due = max(x["published_ns"] for x in releases) + int(final_s * NS)
        if now_ns < due or synced_ns < due:
            continue
        if not _final_labels(store, ledger, labeler, releases, now_ns):
            continue
        labelled = [{"key": x["key"], "label": x["final_label"], "label_ns": x["final_label_ns"]} for x in releases]
        items, res, positives, _ = _score(store, ledger, rule_params(params, r["rule"]), labelled)
        provisional = json.loads(r["result"])
        changed = sum(1 for x in releases if x["final_label"] != x["label"])
        with transaction(store):
            states = miner_states(store)
            final = {}
            for m in sorted(set(provisional) | set(res.miners)):
                before = provisional.get(m, {}).get("skill", 0.0)
                metrics = res.miners[m].metrics() if m in res.miners else {"skill": 0.0}
                adjustment = params.ema_alpha * (metrics["skill"] - before)
                ema = 0.0
                if m in states:
                    ema = corrected(states[m].ema, before, metrics["skill"], params.ema_alpha)
                    adjustment = ema - states[m].ema
                if m in states:
                    store.db.execute("UPDATE miner_state SET ema=? WHERE hotkey=?", (ema, m))
                final[m] = {**metrics, "provisional_skill": before, "adjustment": adjustment, "ema": ema,
                            "uid": provisional.get(m, {}).get("uid")}
            store.db.execute(
                "UPDATE rounds SET final_ns=?, final_n_items=?, final_n_positives=?, final_base_rate=?, "
                "final_changed=?, final_result=? WHERE round_id=?",
                (now_ns, len(items), positives, res.base_rate, changed, json.dumps(final), rid))
        settled.append(rid)
        log.info("round %d settled (final): %d malicious releases, %d label changes", rid, positives, changed)
        for m, v in sorted(final.items(), key=lambda t: -t[1]["skill"]):
            log.info("  %s skill %+.3f -> %+.3f, ema %+.3f", m[:10], v["provisional_skill"], v["skill"], v["ema"])
    publish_pending(store, ledger)
    return settled


def publish_pending(store: Store, ledger: Ledger) -> None:
    """Write each round's provisional and final scores to the ledger. Safe to repeat: a crash
    between the database commit and the ledger append is repaired on the next call."""
    for r in store.rows("SELECT * FROM rounds WHERE ledger_seq IS NULL ORDER BY round_id"):
        miners = {m: {"score_ppm": _ppm(v["skill"]), "ema_ppm": _ppm(v["ema"]), "rounds": v["rounds"]}
                  for m, v in json.loads(r["result"]).items()}
        e = ledger.append("round", {"round_id": r["round_id"], "pool": r["pool"], "n_items": r["n_items"], "n_releases": r["n_releases"],
                                    "n_positives": r["n_positives"], "base_rate_ppm": _ppm(r["base_rate"]), "rule": r["rule"],
                                    "miners": miners})
        store.x("UPDATE rounds SET ledger_seq=? WHERE round_id=?", (e.seq, r["round_id"]))
    for r in store.rows("SELECT * FROM rounds WHERE final_ns IS NOT NULL AND final_ledger_seq IS NULL ORDER BY round_id"):
        miners = {m: {"provisional_ppm": _ppm(v["provisional_skill"]), "final_ppm": _ppm(v["skill"]),
                      "adjustment_ppm": _ppm(v["adjustment"]), "ema_ppm": _ppm(v["ema"])}
                  for m, v in json.loads(r["final_result"]).items()}
        e = ledger.append("settlement", {"round_id": r["round_id"], "n_items": r["final_n_items"],
                                         "n_positives": r["final_n_positives"], "changed_labels": r["final_changed"],
                                         "base_rate_ppm": _ppm(r["final_base_rate"]), "miners": miners})
        store.x("UPDATE rounds SET final_ledger_seq=? WHERE round_id=?", (e.seq, r["round_id"]))
