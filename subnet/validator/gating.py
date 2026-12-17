"""Run the real-world gate (scoring/gate.py) over the validator's records, once a day.

The window is the real releases published in the last ``gate_window_days`` that are at least 12
hours old, one per publisher, scope or numbered name. A release counts as malicious if an advisory or
takedown is known by now and the miners were asked before it was. Each miner's **first-look**
answers are used and no later ones: nothing about them has been published when they are given,
so there is nothing to copy. A release it was sent and did not answer ranks below any answer.

Everything that went in is named in a ``gate`` ledger entry, so ``scripts/audit_rounds.py`` can
run the same function again.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import replace
from typing import Callable, Optional

from groundtruth.labeler import Labeler
from subnet.protocol.ledger import Ledger
from subnet.scoring.engine import Params
from subnet.scoring.gate import one_per_cluster, rank_test
from subnet.scoring.rules import logit

from .settlement import NS, transaction
from .store import Store

log = logging.getLogger("wardmoth.validator")

SETTLED_S = 600          # a first look younger than this may still be collecting answers
NO_ANSWER = -1.0         # ranks below every probability


def stratum(metadata: dict) -> tuple:
    """What the registry says for free. Releases are only compared with others that match on all four."""
    return (bool(metadata.get("first_publish_of_name")), bool(metadata.get("install_scripts")),
            bool(metadata.get("repository")), bool(metadata.get("has_provenance")))


def _chunks(seq: list, n: int = 500):
    return (seq[i:i + n] for i in range(0, len(seq), n))


def window(store: Store, params: Params, at_ns: int, provisional_s: float, *, aside: Optional[set] = None,
           before_seq: Optional[int] = None) -> dict:
    """key -> the release as the gate sees it, before any label: its first look and its stratum.
    ``aside`` and ``before_seq`` give the excluded releases and the ledger as they stood then."""
    until = at_ns - int(provisional_s * NS)
    since = until - int(params.gate_window_days * 86400 * NS)
    if aside is None:
        aside = {r["key"] for r in store.rows("SELECT key FROM excluded")}
    items = {r["key"]: r for r in store.rows(
        "SELECT key, ecosystem, name, version, published_ns, release, label, label_ns, final_label, final_label_ns "
        "FROM items WHERE source IN ('feed', 'catchup') AND published_ns > ? AND published_ns <= ?", (since, until))
        if r["ecosystem"] in params.scored_ecosystems and r["key"] not in aside}
    looks: dict[str, dict] = {}
    for part in _chunks(sorted(items)):
        for c in store.rows("SELECT challenge_id, item_key, issued_ns, ledger_seq FROM challenges WHERE stage=0 AND answers>=0 "
                            f"AND issued_ns <= ? AND item_key IN ({','.join('?' * len(part))})",
                            (at_ns - SETTLED_S * NS, *part)):
            if before_seq is None or c["ledger_seq"] < before_seq:
                looks[c["item_key"]] = c
    meta = {k: json.loads(items[k]["release"])["metadata"] for k in looks}
    keep = one_per_cluster((k, items[k]["ecosystem"], items[k]["name"], meta[k].get("publisher")) for k in looks)
    return {k: {**items[k], "stratum": stratum(meta[k]), "look": looks[k]} for k in sorted(keep)}


def known_positives(releases: dict, labeler: Optional[Labeler], now_ns: int) -> dict[str, int]:
    """key -> when the answer became public, for the releases in the window known to be malicious now."""
    out = {}
    for key, r in releases.items():
        if r["final_label"] is not None:
            if r["final_label"] == 1:
                out[key] = r["final_label_ns"]
        elif r["label"] == 1:
            out[key] = r["label_ns"]
        elif labeler and labeler.store.lookup(r["ecosystem"], r["name"], r["version"]):
            lab = labeler.label(ecosystem=r["ecosystem"], name=r["name"], version=r["version"],
                                published_ns=r["published_ns"], now_ns=now_ns)
            if lab.label == 1:
                out[key] = lab.label_ns
    return out


def measure(store: Store, ledger: Ledger, params: Params, releases: dict, positives: dict[str, int],
            progress: Optional[Callable[[], None]] = None) -> dict:
    """Every miner's rank test over the window. ``positives``: key -> time the answer became public.
    ``progress`` is called after each miner: with many passing miners the whole run takes hours."""
    releases = {k: r for k, r in releases.items() if k not in positives or r["look"]["issued_ns"] < positives[k]}
    positives = {k: positives[k] for k in sorted(positives) if k in releases}
    asked, answers = {}, {}
    for key, r in releases.items():
        entry = ledger.get(r["look"]["ledger_seq"])
        asked[key] = frozenset(entry.body.get("asked", [])) if entry else frozenset()
    by_challenge = {r["look"]["challenge_id"]: k for k, r in releases.items()}
    for part in _chunks(sorted(by_challenge)):
        for a in store.rows("SELECT challenge_id, miner_hotkey, p, abstain, received_ns FROM answers "
                            f"WHERE challenge_id IN ({','.join('?' * len(part))})", tuple(part)):
            if not a["abstain"] and a["p"] is not None:
                answers[by_challenge[a["challenge_id"]], a["miner_hotkey"]] = (a["p"], a["received_ns"])
    digest = hashlib.sha256("|".join([str(len(releases)), *positives]).encode()).hexdigest()
    alpha = params.gate_alpha / (params.gate_hotkeys * params.gate_looks)
    miners = {}
    for hk in sorted({m for who in asked.values() for m in who}):
        groups: dict[tuple, tuple[list, list]] = {}
        for key, r in releases.items():
            if hk not in asked[key]:
                continue
            bad, good = groups.setdefault(r["stratum"], ([], []))
            (bad if key in positives else good).append(answers.get((key, hk), (NO_ANSWER, 0))[0])
        n = sum(len(bad) for bad, good in groups.values() if good)    # only those with something to compare to
        enough = n >= params.gate_positives
        auc, p = rank_test([groups[s] for s in sorted(groups)], alpha=alpha, seed=f"{digest}|{hk}",
                           draws=params.gate_draws if enough else 0)
        miners[hk] = {"positives": n, "auc": auc, "p": p if enough else None,
                      "passed": enough and p <= alpha, "originality": None}
        if progress:
            progress()
    _originality(miners, releases, positives, asked, answers, params)
    return {"releases": len(releases), "positives": positives, "alpha_each": alpha, "miners": miners}


def _originality(miners: dict, releases: dict, positives: dict, asked: dict, answers: dict, params: Params) -> None:
    """Among passing miners only: on each malicious release, an answer within ``originality_delta`` of one
    a passing miner committed earlier earns less, down to nothing for a copy. The mean over those
    releases scales what the miner can claim, so one model on two hotkeys is paid once."""
    passers = [hk for hk, v in miners.items() if v["passed"]]
    for hk in passers:
        got = []
        for key in positives:
            mine = answers.get((key, hk))
            if hk not in asked[key] or mine is None:
                continue
            earlier = [logit(a[0]) for other in passers
                       if other != hk and (a := answers.get((key, other))) is not None and a[1] < mine[1]]
            got.append(min([1.0, *(abs(logit(mine[0]) - x) / params.originality_delta for x in earlier)]))
        miners[hk]["originality"] = sum(got) / len(got) if got else 0.0


def _int(x: Optional[float], scale: int) -> Optional[int]:
    return None if x is None else int(round(x * scale))


def as_entry(result: dict, at_ns: int, params: Params, provisional_s: float) -> dict:
    """The ledger form: integers only, the settings it was computed with, and the positives named so
    anyone can look them up."""
    return {"at_ns": at_ns, "settings": {"window_s": int(params.gate_window_days * 86400), "provisional_s": int(provisional_s),
                                         "positives": params.gate_positives, "alpha_ppm": _int(params.gate_alpha, 10**6),
                                         "hotkeys": params.gate_hotkeys, "looks": params.gate_looks, "draws": params.gate_draws,
                                         "originality_delta_ppm": _int(params.originality_delta, 10**6)},
            "releases": result["releases"], "alpha_each_ppb": _int(result["alpha_each"], 10**9),
            "positives": [{"key": k, "label_ns": v} for k, v in result["positives"].items()],
            "miners": {hk: {"positives": v["positives"], "auc_ppm": _int(v["auc"], 10**6), "p_ppb": _int(v["p"], 10**9),
                            "passed": v["passed"], "originality_ppm": _int(v["originality"], 10**6)}
                       for hk, v in result["miners"].items()}}


def replay(store: Store, ledger: Ledger, params: Params, body: dict, seq: int, aside: set,
           looked: Optional[list] = None) -> dict:
    """A ``gate`` entry computed again, from the validator's records and the settings it names."""
    s = body["settings"]
    params = replace(params, gate_window_days=s["window_s"] / 86400, gate_positives=s["positives"],
                     gate_alpha=s["alpha_ppm"] / 1e6, gate_hotkeys=s["hotkeys"], gate_looks=s.get("looks", 1), gate_draws=s["draws"],
                     originality_delta=s["originality_delta_ppm"] / 1e6)
    releases = window(store, params, body["at_ns"], s["provisional_s"], aside=aside, before_seq=seq)
    if looked is not None:
        looked.extend(r["look"]["challenge_id"] for r in releases.values())   # whose answers the auditor checks
    result = measure(store, ledger, params, releases, {p["key"]: p["label_ns"] for p in body["positives"]})
    return as_entry(result, body["at_ns"], params, s["provisional_s"])


def evaluate(store: Store, ledger: Ledger, params: Params, *, provisional_s: float, labeler: Optional[Labeler] = None,
             now_ns: Optional[int] = None, progress: Optional[Callable[[], None]] = None) -> dict:
    now_ns = now_ns or time.time_ns()
    releases = window(store, params, now_ns, provisional_s)
    result = measure(store, ledger, params, releases, known_positives(releases, labeler, now_ns), progress)
    e = ledger.append("gate", as_entry(result, now_ns, params, provisional_s), ts_ns=now_ns)
    with transaction(store):
        for hk, v in result["miners"].items():
            store.db.execute("INSERT OR REPLACE INTO gate VALUES (?,?,?,?,?,?,?,?,?)",
                             (now_ns, hk, result["releases"], v["positives"], v["auc"], v["p"], int(v["passed"]),
                              v["originality"], e.seq))
        store.db.execute("INSERT OR REPLACE INTO kv VALUES ('gate_at_ns', ?)", (json.dumps(now_ns),))
    log.info("gate: %d releases, %d malicious, %d of %d miners pass", result["releases"], len(result["positives"]),
             sum(v["passed"] for v in result["miners"].values()), len(result["miners"]))
    return result
