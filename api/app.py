"""Wardmoth public API (FastAPI + SQLite, read from the validator's own store and ledger).

Miner answers are published only after the challenge deadline, so the API
cannot be used to copy answers inside the live window (the copier defence in
docs/MECHANISM.md covers what happens after).

  GET  /v1/check     network verdict for one release; ?submit=1 queues an on-demand check
  GET  /v1/feed      recent challenged releases with the network verdict
  GET  /v1/miners    miner standings (moving average, rounds, latest metrics, chain data)
  GET  /v1/rounds    closed scoring rounds; /v1/rounds/{id} for one round in full
  GET  /v1/ledger    signed ledger head and entries; /v1/ledger/prediction for one commitment
  GET  /v1/replay    sealed replay sets (manifests, commitments, benchmark results)
  GET  /v1/uptime    when nothing was running, read from gaps in the ledger
  GET  /v1/network   metagraph snapshot, weight submissions, on-chain anchors
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from pathlib import Path
from datetime import datetime
from statistics import median
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from feeds.registry import no_email
from subnet import traffic
from subnet.protocol.ledger import GENESIS, OPEN_SEQ_SQL, SEAL_MARGIN_NS, head_message
from subnet.scoring.engine import MinerState, Params, parts, shares

DATA = Path(os.environ.get("WARDMOTH_VALIDATOR_DATA", Path.home() / ".wardmoth" / "validator"))
REPO = Path(__file__).resolve().parents[1]
REPLAY_PUBLIC = REPO / "docs" / "replay"
UPTIME_NOTES = REPO / "docs" / "uptime-notes.json"
GATE_PROJECTION = REPO / "docs" / "attack-run" / "gate-projection.json"     # scripts/measure_gate_projection.py
GAP_S = 120                      # a running validator writes to the ledger many times a minute
SLOW_DNS_MS, SLOW_CHAIN_MS = 1000, 3000      # a usual lookup or connection here takes well under half a second
SLOW_SAMPLES = 3                 # slow timings a minute apart before it is called a slow stretch
MIN_ROUNDS = 3
NAME_RX = re.compile(r"^(@[a-z0-9][\w.-]*/)?[A-Za-z0-9][\w.-]{0,213}$")

app = FastAPI(title="Wardmoth API", version="1.0", docs_url="/docs", redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"], allow_headers=["*"])

API_METER = traffic.Meter()
API_TRAFFIC = traffic.Traffic(DATA, 0, meter=API_METER, log_name="traffic_api.jsonl", state_name="traffic_api_state.json") \
    if DATA.exists() else None


class CountBytes:
    """Counts what this API receives and sends to its callers, and writes it out once a minute at most."""

    def __init__(self, inner):
        self.inner, self.last = inner, 0.0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        API_METER.add("api_clients", rx=sum(len(k) + len(v) + 4 for k, v in scope["headers"]) + len(scope["path"]) + 16, n=1)

        async def counted(message):
            size = (sum(len(k) + len(v) + 4 for k, v in message["headers"]) + 15 if message["type"] == "http.response.start"
                    else len(message.get("body", b"")) if message["type"] == "http.response.body" else 0)
            API_METER.add("api_clients", tx=size)
            await send(message)
        await self.inner(scope, receive, counted)
        if API_TRAFFIC is not None and time.time() - self.last > 60:
            self.last = time.time()
            try:
                API_TRAFFIC.sample()
            except OSError:
                pass


app.add_middleware(CountBytes)


def db(name: str = "validator.sqlite") -> sqlite3.Connection:
    path = DATA / name
    if not path.exists():
        raise HTTPException(503, "validator data not available yet")
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def kv(c: sqlite3.Connection, k: str, default=None):
    r = c.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
    return json.loads(r["v"]) if r else default


def pool_states(c) -> tuple[dict, dict, dict]:
    """The two sets of averages, each hotkey's uid, and which hotkeys are registered now."""
    pools: dict[str, dict[str, MinerState]] = {"real": {}, "synthetic": {}}
    uid: dict[str, int] = {}
    for pool, table in (("real", "miner_state"), ("synthetic", "miner_state_synthetic")):
        for r in c.execute(f"SELECT * FROM {table}"):
            pools[pool][r["hotkey"]] = MinerState(r["ema"], r["rounds"])
            uid[r["hotkey"]] = r["uid"]
    # as the validator does it: only hotkeys registered now take part
    neurons = (kv(c, "network", {}) or {}).get("neurons") or []
    registered = {n["hotkey"] for n in neurons} or set(uid)
    return pools, uid, registered


def gate_rows(c) -> list:
    """The latest evaluation of the real-world gate, one row per miner."""
    if not c.execute("SELECT 1 FROM sqlite_master WHERE name='gate'").fetchone():
        return []
    return c.execute("SELECT * FROM gate WHERE at_ns=(SELECT MAX(at_ns) FROM gate)").fetchall()


def passed_now(c) -> dict[str, float]:
    return {r["hotkey"]: r["originality"] or 0.0 for r in gate_rows(c) if r["passed"]}


def days_until(have: int, needed: int, per_day: Optional[float]) -> Optional[float]:
    """Days until ``needed`` malicious releases are in the window, at the measured rate, if the
    validator stays up. None if no rate has been measured."""
    if have >= needed:
        return 0.0
    return (needed - have) / per_day if per_day else None


_UPTIME = [0.0, None]


def uptime_fraction() -> Optional[float]:
    """Share of the ledger's life with an entry at least every ``GAP_S``; refreshed every five minutes."""
    if time.monotonic() - _UPTIME[0] < 300:
        return _UPTIME[1]
    try:
        c = db("ledger.sqlite")
        first, last = c.execute("SELECT MIN(ts_ns), MAX(ts_ns) FROM ledger").fetchone()
        down = c.execute("SELECT COALESCE(SUM(ts_ns - before), 0) FROM (SELECT ts_ns, LAG(ts_ns) OVER (ORDER BY seq) AS before FROM ledger) "
                         "WHERE ts_ns - before > ?", (GAP_S * 1_000_000_000,)).fetchone()[0]
        frac = round(1 - down / (last - first), 4) if first and last > first else None
    except (HTTPException, sqlite3.Error):
        frac = None
    _UPTIME[:] = [time.monotonic(), frac]
    return frac


def at_uptime(cells: dict, u: float) -> float:
    """A measured quantity at the uptimes the projection simulated ("27%", "60%", ...), read at ``u`` by straight lines."""
    points = [(0.0, 0.0)] + sorted((float(k.rstrip("%")) / 100, v) for k, v in cells.items())
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        if u <= x1:
            return y0 + (y1 - y0) * (u - x0) / (x1 - x0)
    return points[-1][1]


CHECKPOINT_2_END = "2026-12-22"          # the hackathon's second submission checkpoint closes at the end of this day
FILL_LAG_DAYS = 2.0                      # an advisory comes a median 38 hours after its release, and a release must be 12 hours old


def policy_option(policy: dict) -> str:
    """Which row of the measured options describes how the validator now chooses what to challenge."""
    young, late = policy.get("selection") == "young", (policy.get("catch_up_hours") or 0) > 0
    return "a_plus_b" if young and late else "b_new_package_unscoped" if young else "a_catch_up" if late else "now"


def projection_view(needed: int, uptime: Optional[float], policy: Optional[dict] = None, window_days: float = 14) -> Optional[dict]:
    """What scripts/measure_gate_projection.py measured: how many distinct malicious releases a validator that
    challenges the way this one does would hold in a window, in the days since the last wave of them, and how
    long it took in the wave before; for several uptimes, so that a better-hosted validator can be read off.
    None if that has not been run."""
    policy = policy or {}
    try:
        doc = json.loads(GATE_PROJECTION.read_text(encoding="utf-8"))
        name = policy_option(policy)
        mine = doc["options"][name]
        regime, wave = doc["registry_malicious_answerable"]["quiet"], doc["registry_malicious_answerable"]["wave"]
        per_window = {k: v["quiet"]["distinct_in_14_days"] for k, v in mine.items()}
        full = per_window["100%"]
        here = round(at_uptime(per_window, uptime), 1) if uptime is not None else None
        fill = lambda per: None if per < needed else round(window_days * needed / per + FILL_LAG_DAYS, 1)
        rows = [{"uptime": float(k.rstrip("%")) / 100, "per_window": v, "days_to_open": fill(v),
                 "days_to_open_in_a_wave": (mine[k]["wave"].get("to_20") or {}).get("median_days") if k != "100%" else None}
                for k, v in sorted(per_window.items(), key=lambda kv: float(kv[0].rstrip("%")))]
        days_at_90 = (mine["90%"]["wave"].get("to_20") or {}).get("median_days")
        wave_full = mine["100%"]["wave"]["distinct_per_day"] * window_days
    except (OSError, ValueError, KeyError, TypeError):
        return None
    since_ns = policy.get("since_ns")
    best = fill(full)
    earliest = None
    if since_ns and best is not None:
        earliest = time.strftime("%Y-%m-%d", time.gmtime(since_ns / 1e9 + best * 86400))
    wave_days = min((r["days_to_open_in_a_wave"] for r in rows if r["days_to_open_in_a_wave"]), default=None)
    wave_earliest = time.strftime("%Y-%m-%d", time.gmtime(since_ns / 1e9 + wave_days * 86400)) if since_ns and wave_days else None
    return {"measured": doc["measured"], "since": regime["from"], "until": regime["to"], "wave_from": wave["from"], "wave_to": wave["to"],
            "needed": needed, "uptime": uptime, "option": name, "policy_since_ns": since_ns, "rows": rows,
            "per_window_never_stopping": full, "per_window_at_uptime": here,
            "opens": bool(here is not None and here >= needed), "opens_if_never_stopping": full >= needed,
            "earliest_open_never_stopping": earliest, "earliest_open_in_a_wave": wave_earliest,
            "before_checkpoint_2": bool((earliest and earliest <= CHECKPOINT_2_END) or (wave_earliest and wave_earliest <= CHECKPOINT_2_END)),
            "checkpoint_2_ends": CHECKPOINT_2_END,
            "wave_per_window_never_stopping": wave_full, "wave_days_at_90_percent_uptime": days_at_90}


def gate_view(c) -> dict:
    """Who has passed the real-world gate, and what it takes."""
    p = params_of(c)
    rows = gate_rows(c)
    projection = projection_view(p.gate_positives, uptime_fraction(), kv(c, "policy", {}) or {}, p.gate_window_days)
    per_day = None
    if projection and projection["opens"]:
        per_day = projection["per_window_at_uptime"] / p.gate_window_days
    miners = {r["hotkey"]: {"positives": r["positives"], "auc": r["auc"], "p": r["p"], "passed": bool(r["passed"]),
                            "originality": r["originality"],
                            "days_to_needed": days_until(r["positives"], p.gate_positives, per_day)}
              for r in rows}
    return {"window_days": p.gate_window_days, "needed": p.gate_positives, "alpha": p.gate_alpha, "hotkeys": p.gate_hotkeys,
            "looks": p.gate_looks, "alpha_each": p.gate_alpha / (p.gate_hotkeys * p.gate_looks),
            "evaluated_ns": rows[0]["at_ns"] if rows else None, "releases": rows[0]["releases"] if rows else None,
            "positives_seen": max((r["positives"] for r in rows), default=0), "projection": projection,
            "positives_per_day": per_day, "days_to_needed_from_none": days_until(0, p.gate_positives, per_day), "miners": miners}


def emission_split(c, now_ns: int) -> dict:
    """Where the weight rule sends miner emission now, and how far the next real-world round is."""
    pools, _, registered = pool_states(c)
    cfg, p = kv(c, "config", {}) or {}, params_of(c)
    syn, real = parts(*({hk: s for hk, s in pools[k].items() if hk in registered} for k in ("real", "synthetic")), p,
                      {hk: o for hk, o in passed_now(c).items() if hk in registered})
    waiting = c.execute("SELECT COUNT(*) n, COALESCE(SUM(label = 1), 0) bad FROM items WHERE label IS NOT NULL "
                        "AND round_id IS NULL AND source='feed' AND ecosystem='npm' AND published_ns <= ? "
                        "AND key NOT IN (SELECT key FROM excluded)",
                        (now_ns - int(cfg.get("maturity_s", 0) * 1e9),)).fetchone()
    return {"synthetic": sum(syn.values()), "real": sum(real.values()),
            "burned": max(0.0, 1.0 - sum(syn.values()) - sum(real.values())),
            "synthetic_cap": p.synthetic_cap, "synthetic_cap_proven": p.synthetic_cap_proven,
            "real_rounds": c.execute("SELECT COUNT(*) FROM rounds WHERE pool='real'").fetchone()[0],
            "next_real_round": {"releases": waiting["n"], "malicious": waiting["bad"], "needed": p.min_positives}}


def miner_weights(c) -> dict[str, dict]:
    """Each miner's two pool averages and the share of miner emission the weight rule gives it."""
    pools, uid, registered = pool_states(c)
    weight = shares(*({hk: s for hk, s in pools[k].items() if hk in registered} for k in ("real", "synthetic")),
                    params_of(c), {hk: o for hk, o in passed_now(c).items() if hk in registered})
    out = {}
    for hk in sorted(uid):
        real, syn = pools["real"].get(hk), pools["synthetic"].get(hk)
        out[hk] = {"weight": weight.get(hk, 0.0), "rounds": sum(s.rounds for s in (real, syn) if s), "uid": uid[hk],
                   "eligible": weight.get(hk, 0.0) > 0,
                   "real": {"ema": real.ema, "rounds": real.rounds} if real else None,
                   "synthetic": {"ema": syn.ema, "rounds": syn.rounds} if syn else None}
    return out


def params_of(c) -> Params:
    saved = (kv(c, "config", {}) or {}).get("params") or {}
    return Params.from_config(saved)


def source_of(r) -> str:
    return "synthetic" if r["source"] == "synthetic" else "real"


def detector_of(model: Optional[str]) -> Optional[str]:
    """Which version of the reference detector produced an answer, from the model tag the miner signed."""
    if not model:
        return None
    model = model.split(":", 1)[-1]        # the twin signs "attack-twin:<detector tag>"
    return "v2" if model.startswith("wardmoth-capability-v2") else "v1" if model.startswith("wardmoth-static-lr") else None


def round_detectors(c, round_id: int) -> dict:
    """hotkey -> the detector version(s) behind that miner's answers in one round, "v1+v2" if both."""
    seen: dict[str, set] = {}
    # CROSS JOIN keeps the items of the round as the outer loop, so only their answers are read
    for r in c.execute("SELECT DISTINCT a.miner_hotkey, a.model FROM items i CROSS JOIN challenges ch ON ch.item_key=i.key "
                       "CROSS JOIN answers a ON a.challenge_id=ch.challenge_id WHERE i.round_id=?", (round_id,)):
        v = detector_of(r["model"])
        if v:
            seen.setdefault(r["miner_hotkey"], set()).add(v)
    return {hk: "+".join(sorted(v)) for hk, v in seen.items()}


def all_round_detectors(c) -> dict:
    """round_id -> what round_detectors says for it, for every round, in one pass over the answers."""
    seen: dict[int, dict[str, set]] = {}
    for r in c.execute("SELECT DISTINCT i.round_id, a.miner_hotkey, a.model FROM answers a JOIN challenges ch "
                       "ON ch.challenge_id=a.challenge_id JOIN items i ON i.key=ch.item_key WHERE i.round_id IS NOT NULL"):
        v = detector_of(r["model"])
        if v:
            seen.setdefault(r["round_id"], {}).setdefault(r["miner_hotkey"], set()).add(v)
    return {rid: {hk: "+".join(sorted(v)) for hk, v in by.items()} for rid, by in seen.items()}


def round_detector(by_miner: dict) -> Optional[str]:
    return "+".join(sorted({v for tag in by_miner.values() for v in tag.split("+")})) or None


def verdict(c, item_key: str, now_ns: int, states: dict) -> dict:
    """Combine the published (past-deadline) answers of the latest stage that has any."""
    rows = c.execute(
        "SELECT a.*, ch.stage, ch.deadline_ns FROM answers a JOIN challenges ch ON ch.challenge_id=a.challenge_id "
        "WHERE ch.item_key=? AND ch.deadline_ns < ? ORDER BY ch.stage DESC, a.received_ns", (item_key, now_ns)).fetchall()
    if not rows:
        return {"probability_malicious": None, "stage": None, "answers": 0, "method": None, "predictions": []}
    top = rows[0]["stage"]
    latest = [r for r in rows if r["stage"] == top and not r["abstain"]]
    ws = [(states.get(r["miner_hotkey"], {}).get("weight", 0.0), r["p"]) for r in latest]
    if sum(w for w, _ in ws) > 0:
        p = sum(w * x for w, x in ws) / sum(w for w, _ in ws)
        method = "weighted by each miner's weight"
    elif latest:
        p = median(r["p"] for r in latest)
        method = "median (no miner has earned weight yet)"
    else:
        p, method = None, "all miners abstained"
    preds = [{"miner_hotkey": r["miner_hotkey"], "uid": r["uid"], "stage": r["stage"],
              "probability_malicious": r["p"], "abstain": bool(r["abstain"]), "latency_ms": r["latency_ms"],
              "model": r["model"], "detector": detector_of(r["model"]), "evidence": json.loads(r["evidence"] or "[]"),
              "ledger_seq": r["ledger_seq"],
              "miner_weight": states.get(r["miner_hotkey"], {}).get("weight", 0.0)} for r in rows]
    return {"probability_malicious": p, "stage": top, "answers": len(latest), "method": method, "predictions": preds}


def item_view(c, r, now_ns, states, full=False) -> dict:
    v = verdict(c, r["key"], now_ns, states)
    settled = r["final_label"] is not None     # past the 7-day settlement
    sources = r["final_sources"] if settled else r["label_sources"]
    out = {"key": r["key"], "ecosystem": r["ecosystem"], "name": r["name"], "version": r["version"],
           "source": source_of(r),          # "synthetic" = a validator-made mutation, never a registry release
           "published_ns": r["published_ns"], "first_seen_ns": r["first_seen_ns"], "first_publish": bool(r["first_publish"]),
           "label": r["final_label"] if settled else r["label"],
           "label_ns": r["final_label_ns"] if settled else r["label_ns"],
           "label_sources": json.loads(sources) if sources else [],
           "label_stage": "final" if settled else ("provisional" if r["label"] is not None else None),
           "provisional_label": r["label"],
           "verdict": {k: v[k] for k in ("probability_malicious", "stage", "answers", "method")}}
    if full:
        out["predictions"] = v["predictions"]
        rel = json.loads(r["release"])
        out["release"] = {k: rel.get(k) for k in ("published_at", "tarball_url", "tarball_integrity")}
        out["metadata"] = rel.get("metadata", {})
        if out["metadata"].get("author"):     # releases recorded before addresses were left out
            out["metadata"] = {**out["metadata"], "author": no_email(out["metadata"]["author"])}
        out["challenges"] = [dict(x) for x in c.execute(
            "SELECT challenge_id, stage, issued_ns, deadline_ns, ledger_seq, miners, answers FROM challenges "
            "WHERE item_key=? ORDER BY stage", (r["key"],))]
    return out


@app.get("/v1/check")
def check(ecosystem: str = Query(pattern="^(npm|PyPI)$"), name: str = Query(min_length=1, max_length=214),
          version: Optional[str] = Query(default=None, max_length=128), submit: bool = False):
    if not NAME_RX.match(name):
        raise HTTPException(400, "invalid package name")
    c = db()
    now = time.time_ns()
    states = miner_weights(c)
    if version:
        r = c.execute("SELECT * FROM items WHERE ecosystem=? AND name=? AND version=?", (ecosystem, name, version)).fetchone()
    else:
        r = c.execute("SELECT * FROM items WHERE ecosystem=? AND name=? ORDER BY published_ns DESC LIMIT 1",
                      (ecosystem, name)).fetchone()
    queued = None
    if submit and not r:
        queued = enqueue(ecosystem, name, version)
    key = r["key"] if r else f"{ecosystem}:{name}@{version}"
    aside = c.execute("SELECT reason FROM excluded WHERE key=?", (key,)).fetchone()
    excluded = aside["reason"] if aside else None
    if not r:
        message = f"not scored: {excluded}" if excluded else "not challenged yet"
        return {"known": False, "ecosystem": ecosystem, "name": name, "version": version, "queued": queued,
                "predictions": [], "excluded": excluded,
                "message": message + ("; queued for the network" if queued and queued.get("queued") else "")}
    v = item_view(c, r, now, states, full=True)
    return {"known": True, "queued": queued, "excluded": excluded, **v}


def enqueue(ecosystem: str, name: str, version: Optional[str]) -> dict:
    """On-demand checks go into a small queue the validator drains (rate-limited there)."""
    path = DATA / "requests.sqlite"
    c = sqlite3.connect(str(path))
    c.execute("CREATE TABLE IF NOT EXISTS requests (id INTEGER PRIMARY KEY, ecosystem TEXT, name TEXT, version TEXT, "
              "at_ns INTEGER, status TEXT DEFAULT 'queued', detail TEXT)")
    recent = c.execute("SELECT COUNT(*) FROM requests WHERE at_ns > ?", (time.time_ns() - 60 * 10**9,)).fetchone()[0]
    if recent >= 30:
        c.close()
        return {"queued": False, "reason": "on-demand queue is full; try again in a minute"}
    dup = c.execute("SELECT id, status FROM requests WHERE ecosystem=? AND name=? AND IFNULL(version,'')=IFNULL(?,'') "
                    "AND at_ns > ?", (ecosystem, name, version, time.time_ns() - 3600 * 10**9)).fetchone()
    if dup:
        c.close()
        return {"queued": True, "request_id": dup[0], "status": dup[1]}
    cur = c.execute("INSERT INTO requests(ecosystem, name, version, at_ns) VALUES (?,?,?,?)",
                    (ecosystem, name, version, time.time_ns()))
    c.commit()
    rid = cur.lastrowid
    c.close()
    return {"queued": True, "request_id": rid, "status": "queued"}


@app.get("/v1/feed")
def feed(limit: int = Query(50, ge=1, le=200), before_ns: Optional[int] = None, min_p: float = Query(0.0, ge=0, le=1),
         ecosystem: Optional[str] = Query(default=None, pattern="^(npm|PyPI)$"),
         source: Optional[str] = Query(default=None, pattern="^(real|synthetic)$")):
    c = db()
    now = time.time_ns()
    states = miner_weights(c)
    q = "SELECT * FROM items WHERE first_seen_ns < ?"
    args: list = [before_ns or now + 1]
    if ecosystem:
        q += " AND ecosystem=?"
        args.append(ecosystem)
    if source:
        q += " AND source = 'synthetic'" if source == "synthetic" else " AND source != 'synthetic'"
    q += " ORDER BY first_seen_ns DESC LIMIT ?"
    args.append(limit * 4 if min_p > 0 else limit)
    out = []
    for r in c.execute(q, args):
        v = item_view(c, r, now, states)
        p = v["verdict"]["probability_malicious"]
        if min_p > 0 and (p is None or p < min_p):
            continue
        out.append(v)
        if len(out) >= limit:
            break
    stats = c.execute("SELECT SUM(source != 'synthetic') n, SUM(source != 'synthetic' AND COALESCE(final_label, label)=1) pos, "
                      "SUM(source != 'synthetic' AND label IS NOT NULL) labelled, SUM(source = 'synthetic') synthetic "
                      "FROM items").fetchone()
    return {"items": out, "totals": dict(stats), "now_ns": now}


@app.get("/v1/miners")
def miners():
    c = db()
    states = miner_weights(c)
    net = kv(c, "network", {}) or {}
    last = c.execute("SELECT round_id, result FROM rounds ORDER BY round_id DESC LIMIT 1").fetchone()
    latest, per_pool = {}, {}
    for pool in ("real", "synthetic"):
        r = c.execute("SELECT result FROM rounds WHERE pool=? ORDER BY round_id DESC LIMIT 1", (pool,)).fetchone()
        per_pool[pool] = json.loads(r["result"]) if r else {}
    latest = json.loads(last["result"]) if last else {}
    done = c.execute("SELECT round_id, final_result FROM rounds WHERE final_ns IS NOT NULL ORDER BY final_ns DESC, "
                     "round_id DESC LIMIT 1").fetchone()
    settled = json.loads(done["final_result"]) if done else {}
    answered = {r["miner_hotkey"]: dict(r) for r in c.execute(
        "SELECT miner_hotkey, COUNT(*) answers, AVG(latency_ms) latency_ms, SUM(abstain) abstains FROM answers GROUP BY miner_hotkey")}
    fails = {r["miner_hotkey"]: r["n"] for r in c.execute("SELECT miner_hotkey, COUNT(*) n FROM failures GROUP BY miner_hotkey")}
    models = {r["miner_hotkey"]: r["model"] for r in c.execute(
        "SELECT miner_hotkey, model FROM answers WHERE rowid IN (SELECT MAX(rowid) FROM answers GROUP BY miner_hotkey)")}
    by_source: dict[str, dict] = {}       # hotkey -> {"synthetic": version, "real": version} of its newest answers
    for r in c.execute("SELECT a.miner_hotkey, i.source = 'synthetic' AS synth, a.model, MAX(a.rowid) FROM answers a "
                       "JOIN challenges ch ON ch.challenge_id=a.challenge_id JOIN items i ON i.key=ch.item_key "
                       "GROUP BY a.miner_hotkey, synth"):
        by_source.setdefault(r["miner_hotkey"], {})["synthetic" if r["synth"] else "real"] = detector_of(r["model"])
    last_round = round_detectors(c, last["round_id"]) if last else {}
    gate = gate_view(c)
    out = []
    for n in net.get("neurons", []):
        hk = n["hotkey"]
        s = states.get(hk, {})
        out.append({**n, "weight": s.get("weight", 0.0), "rounds": s.get("rounds", 0), "eligible": s.get("eligible", False),
                    "real": s.get("real"), "synthetic": s.get("synthetic"),
                    "latest_real": per_pool["real"].get(hk), "latest_synthetic": per_pool["synthetic"].get(hk),
                    "latest_round": latest.get(hk),
                    "latest_settled": ({"round_id": done["round_id"], "provisional_skill": settled[hk]["provisional_skill"],
                                        "final_skill": settled[hk]["skill"]} if hk in settled else None),
                    "model": models.get(hk), "detector": (by_source.get(hk) or {}).get("synthetic") or detector_of(models.get(hk)),
                    "detector_real": (by_source.get(hk) or {}).get("real"),
                    "latest_round_detector": last_round.get(hk), "gate": gate["miners"].get(hk), "answers": (answered.get(hk) or {}).get("answers", 0),
                    "mean_latency_ms": (answered.get(hk) or {}).get("latency_ms"), "failures": fails.get(hk, 0)})
    return {"miners": out, "gate": {k: v for k, v in gate.items() if k != "miners"},
            "latest_round_id": last["round_id"] if last else None, "min_rounds": MIN_ROUNDS,
            "owner_uid": net.get("owner_uid"), "block": net.get("block")}


BUILT = "CASE WHEN instr(s.base_key, ' ') > 0 THEN 'chimera' ELSE 'single' END"


def round_generator(c, r) -> Optional[str]:
    """How a synthetic round's challenges were built: from one release each ("single"), from several
    ("chimera"), or both. Only the fact is published, never which releases."""
    if r["pool"] != "synthetic":
        return None
    kinds = {x[0] for x in c.execute(f"SELECT DISTINCT {BUILT} FROM items i JOIN sealed s ON s.item_key = i.key "
                                     "WHERE i.round_id=?", (r["round_id"],))}
    return "+".join(sorted(kinds, reverse=True)) or None


def all_round_generators(c) -> dict:
    """round_id -> what round_generator says for it, for every synthetic round, in one query."""
    kinds: dict[int, set] = {}
    for rid, kind in c.execute(f"SELECT DISTINCT i.round_id, {BUILT} FROM sealed s JOIN items i ON i.key = s.item_key "
                               "JOIN rounds r ON r.round_id = i.round_id WHERE r.pool='synthetic'"):
        kinds.setdefault(rid, set()).add(kind)
    return {rid: "+".join(sorted(k, reverse=True)) for rid, k in kinds.items()}


@app.get("/v1/rounds")
def rounds(limit: int = Query(50, ge=1, le=500)):
    c = db()
    rows = c.execute("SELECT round_id, pool, closed_ns, n_items, n_releases, n_positives, base_rate, weights, ledger_head, result, "
                     "final_ns, final_n_items, final_n_positives, final_base_rate, final_changed, final_result "
                     "FROM rounds ORDER BY round_id DESC LIMIT ?", (limit,)).fetchall()
    final_s = (kv(c, "config", {}) or {}).get("final_s")
    # one query each for all the rounds: asking round by round reads every answer once per round
    detectors, generators = all_round_detectors(c), all_round_generators(c)
    newest = dict(c.execute("SELECT round_id, MAX(published_ns) FROM items WHERE round_id IS NOT NULL GROUP BY round_id"))
    return {"rounds": [round_summary(r, final_s, detectors.get(r["round_id"], {}), generators.get(r["round_id"]),
                                     newest.get(r["round_id"])) for r in rows]}


def round_summary(r, final_s, detectors: dict, generator: Optional[str], newest: Optional[int]) -> dict:
    """One round with each miner's provisional score and, once settled, its final score."""
    provisional = json.loads(r["result"])
    final = json.loads(r["final_result"]) if r["final_result"] else {}
    out = {k: r[k] for k in ("round_id", "closed_ns", "n_items", "n_releases", "n_positives", "base_rate", "ledger_head",
                             "final_ns", "final_n_items", "final_n_positives", "final_base_rate", "final_changed")}
    synthetic = r["pool"] == "synthetic"
    out.update(detector=round_detector(detectors), generator=generator, pool=r["pool"], status="sealed" if synthetic else "final" if r["final_ns"] else "provisional",
               weights=json.loads(r["weights"]),
               final_due_ns=newest + int(final_s * 1e9) if newest and final_s and not synthetic else None,
               miners=[{"hotkey": hk, "uid": (provisional.get(hk) or final.get(hk) or {}).get("uid"),
                        "detector": detectors.get(hk),
                        "provisional_skill": (provisional.get(hk) or {}).get("skill"),
                        "final_skill": (final.get(hk) or {}).get("skill")} for hk in sorted(set(provisional) | set(final))])
    return out


@app.get("/v1/rounds/{round_id}")
def round_detail(round_id: int):
    c = db()
    r = c.execute("SELECT * FROM rounds WHERE round_id=?", (round_id,)).fetchone()
    if not r:
        raise HTTPException(404, "no such round")
    items = [dict(x) for x in c.execute("SELECT key, label, label_ns, label_sources, final_label, final_label_ns, "
                                        "final_sources FROM items WHERE round_id=?", (round_id,))]
    status = "sealed" if r["pool"] == "synthetic" else "final" if r["final_ns"] else "provisional"
    detectors = round_detectors(c, round_id)
    return {**dict(r), "status": status, "detector": round_detector(detectors), "generator": round_generator(c, r), "detectors": detectors, "result": json.loads(r["result"]),
            "final_result": json.loads(r["final_result"]) if r["final_result"] else None,
            "weights": json.loads(r["weights"]), "releases": items}


def public_seq(c, live_seq: int) -> int:
    """The newest ledger entry that may be shown. Pass a head read *before* this call: any answer
    up to it belongs to a challenge the query below can already see."""
    opened = c.execute(OPEN_SEQ_SQL, (time.time_ns() - SEAL_MARGIN_NS,)).fetchone()[0]
    return live_seq if opened is None else min(live_seq, opened)


@app.get("/v1/ledger")
def ledger(start: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
    c = db()
    head = kv(c, "head")
    lc = db("ledger.sqlite")
    live = lc.execute("SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
    public = public_seq(c, live["seq"] if live else -1)
    rows = lc.execute("SELECT seq, kind, ts_ns, prev, hash, body FROM ledger WHERE seq >= ? AND seq <= ? "
                      "ORDER BY seq LIMIT ?", (start, public, limit)).fetchall()
    live = lc.execute("SELECT seq, hash FROM ledger WHERE seq = ?", (public,)).fetchone()
    anchors = [dict(a) for a in c.execute("SELECT * FROM anchors ORDER BY at_ns DESC LIMIT 20")]
    return {"genesis": GENESIS, "signed_head": head,
            "head_message": head_message(head["seq"], head["hash"]).decode() if head else None,
            "live_head": dict(live) if live else None, "anchors": anchors,
            "entries": [{**dict(r), "body": json.loads(r["body"])} for r in rows]}


@app.get("/v1/ledger/prediction")
def ledger_prediction(challenge_id: str = Query(pattern="^[0-9a-f]{64}$"), miner_hotkey: str = Query(min_length=46, max_length=50)):
    c = db()
    ch = c.execute("SELECT deadline_ns FROM challenges WHERE challenge_id=?", (challenge_id,)).fetchone()
    if not ch or ch["deadline_ns"] >= time.time_ns():
        raise HTTPException(404, "unknown challenge, or its answers are not public yet")
    lc = db("ledger.sqlite")
    r = lc.execute("SELECT seq, kind, ts_ns, prev, hash, body FROM ledger WHERE kind='prediction' "
                   "AND json_extract(body,'$.challenge_id')=? AND json_extract(body,'$.miner_hotkey')=?",
                   (challenge_id, miner_hotkey)).fetchone()
    if not r:
        raise HTTPException(404, "no such prediction")
    head = lc.execute("SELECT MAX(seq) FROM ledger").fetchone()[0]
    if r["seq"] > public_seq(c, head):       # its place in the chain cannot be checked yet
        raise HTTPException(404, "not in the published ledger yet; try again in a minute")
    return {**dict(r), "body": json.loads(r["body"])}


def uptime_notes() -> list[dict]:
    """What happened to the machine and its connection, in time order: the operator's notes, the sleeps,
    wakes, restarts and port failures that ``scripts/keepawake.ps1`` copies out of the Windows event log
    beside the database, and the chain outages the validator records there."""
    found = []
    try:
        found += json.loads(UPTIME_NOTES.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    for name in ("power.jsonl", "chain.jsonl"):
        found += json_lines(DATA / name)
    ns = lambda text: int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1e9)
    out = []
    for n in found:
        try:
            out.append({"at": ns(n["at"]), "until": ns(n["until"]) if n.get("until") else None,
                        "kind": n.get("kind"), "cause": str(n["cause"])})
        except (KeyError, TypeError, ValueError, AttributeError):
            pass
    return sorted(out, key=lambda x: x["at"])


def json_lines(path: Path) -> list[dict]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            pass                      # a line cut off mid-write
    return out


def chain_down_since(now_ns: int) -> Optional[int]:
    """When the outage the validator is in now began, once it has lasted as long as a gap."""
    try:
        since = (kv(db(), "chain") or {}).get("down_since_ns")
    except (HTTPException, sqlite3.Error):
        return None
    return since if since and now_ns - since >= GAP_S * 1_000_000_000 else None


def clipped(spans: list[tuple[int, int]], a: int, b: int) -> list[tuple[int, int]]:
    """The parts of ``spans`` inside [a, b], overlaps joined."""
    out: list[tuple[int, int]] = []
    for x, y in sorted((max(a, x), min(b, y)) for x, y in spans):
        if y <= x:
            continue
        if out and x <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], y))
        else:
            out.append((x, y))
    return out


def subtract(spans: list[tuple[int, int]], cut: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """``spans`` without the time covered by ``cut``."""
    out = []
    for x, y in spans:
        for c, d in sorted(cut):
            if d <= x or c >= y:
                continue
            if c > x:
                out.append((x, c))
            x = max(x, d)
        if x < y:
            out.append((x, y))
    return out


def network_samples() -> list[dict]:
    """The validator's once-a-minute timings, oldest first."""
    out = []
    for r in json_lines(DATA / "network.jsonl"):
        try:
            at = int(datetime.fromisoformat(r["at"].replace("Z", "+00:00")).timestamp()) * 1_000_000_000
            out.append({"at": at, "dns_ms": r["dns_ms"], "chain_ms": r["chain_ms"]})
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return out


def slow(sample: dict) -> bool:
    """A failed or slow name lookup, or a slow connection. An endpoint that does not answer at all
    while lookups are quick is the chain's outage, not the network's."""
    dns, chain = sample["dns_ms"], sample["chain_ms"]
    return dns is None or dns >= SLOW_DNS_MS or (chain is not None and chain >= SLOW_CHAIN_MS)


def slow_stretches(samples: list[dict]) -> list[tuple[int, int]]:
    """Runs of at least ``SLOW_SAMPLES`` slow timings a minute apart, as (from, to)."""
    runs: list[list[int]] = [[]]
    for s in samples:
        if runs[-1] and (not slow(s) or s["at"] - runs[-1][-1] > 150 * 1_000_000_000):
            runs.append([])
        if slow(s):
            runs[-1].append(s["at"])
    return [(r[0], r[-1] + 60 * 1_000_000_000) for r in runs if len(r) >= SLOW_SAMPLES]


def network_record(now_ns: int) -> Optional[dict]:
    samples = network_samples()
    if not samples:
        return None
    stretches = slow_stretches(samples)
    latest = samples[-1]
    current = stretches and slow(latest) and now_ns - latest["at"] <= 180 * 1_000_000_000 and stretches[-1][1] > latest["at"]
    day = now_ns - 86400 * 1_000_000_000
    return {"slow_since_ms": stretches[-1][0] // 1_000_000 if current else None,
            "latest": {"at_ms": latest["at"] // 1_000_000, "dns_ms": latest["dns_ms"], "chain_ms": latest["chain_ms"]},
            "slow_at": {"dns_ms": SLOW_DNS_MS, "chain_ms": SLOW_CHAIN_MS, "samples": SLOW_SAMPLES},
            "slow": [{"from_ms": x // 1_000_000, "to_ms": y // 1_000_000, "seconds": (y - x) // 1_000_000_000}
                     for x, y in stretches],
            "last_day": [[s["at"] // 1_000_000_000, s["dns_ms"], s["chain_ms"]] for s in samples if s["at"] >= day]}


def asleep_spans(a: int, b: int, notes: list[dict], slack: int) -> list[tuple[int, int]]:
    """When, inside the gap [a, b], the laptop was asleep or off: from each sleep until it woke or restarted."""
    marks = [n for n in notes if n["kind"] in ("sleep", "wake", "restart")]
    slept = [(n["at"], next((m["at"] for m in marks[i + 1:]), b))
             for i, n in enumerate(marks) if n["kind"] == "sleep" and a - slack <= n["at"] < b]
    return clipped(slept, a, b)


def awake_outages(outages: list[tuple[int, int]], gaps: list[tuple[int, int]], notes: list[dict],
                  slack: int) -> list[tuple[int, int]]:
    """The parts of each chain outage in which the laptop was awake and something was running to try the chain.
    A recorded outage lasts from the first failed call to the next good one, sleeps included."""
    away = [span for a, b in gaps for span in asleep_spans(a, b, notes, slack)]
    away += [(n["at"], n["until"]) for n in notes if n["kind"] == "launcher" and n["until"]]
    return [(x, y) for outage in outages for x, y in subtract([outage], away) if y - x >= GAP_S * 1_000_000_000]


def gap_cause(a: int, b: int, notes: list[dict], parts: list[dict], slack: int) -> str:
    """What was recorded about the gap [a, b], in the order it happened. Left out: the wake that ended the stretch
    before it, chain notes when none of the gap was put down to the chain, and Windows waking only to move a
    sleeping laptop into hibernation."""
    unreachable = any(p["kind"] == "chain unreachable" for p in parts)
    near = sorted((n for n in notes if n["at"] <= b and (n["until"] or n["at"]) >= a - slack),
                  key=lambda n: n["until"] if n["kind"] == "launcher" and n["until"] else n["at"])   # told when noticed
    said: list[str] = []
    for i, n in enumerate(near):
        if (n["kind"] == "chain" and not unreachable) or (n["kind"] == "wake" and n["at"] < a):
            continue
        # recorded before scripts/keepawake.ps1 had words for these reasons
        text = n["cause"].replace("see the reason (Windows sleep reason: Battery)",
                                  "the battery ran low (Windows sleep reason: Battery)")
        text = text.replace("see the reason (", "for another reason (")
        if n["kind"] == "wake" and "S4 Doze to Hibernate" in text:
            after = near[i + 1] if i + 1 < len(near) else None
            if after and after["kind"] == "sleep" and "Hibernate from Sleep" in after["cause"]:
                continue                                        # the next line says it
            text = "Windows woke the laptop only to move it from sleep into hibernation."
        if text not in said:
            said.append(text)
    return " ".join(said) or "not recorded"


def gap_parts(a: int, b: int, notes: list[dict], chain: list[tuple[int, int]], slack: int,
              slow_spans: list[tuple[int, int]] = ()) -> list[dict]:
    """How much of a gap was the laptop asleep, how much the chain out of reach while it was awake,
    how much the network slow, and how much none of these."""
    asleep = asleep_spans(a, b, notes, slack)
    waiting = clipped([(n["at"], n["until"]) for n in notes if n["kind"] == "launcher" and n["until"]], a, b)
    out_of_reach = subtract(clipped(chain, a, b), waiting)        # nothing was running to try the chain while it waited to be started
    length = lambda spans: sum(y - x for x, y in spans)
    both = sum(length(clipped(out_of_reach, x, y)) for x, y in asleep)
    network = clipped(list(slow_spans), a, b)
    counted = sum(length(clipped(network, x, y)) for x, y in clipped(asleep + out_of_reach, a, b))
    waited = length(waiting) - sum(length(clipped(waiting, x, y)) for x, y in asleep)       # awake, but nothing had started it yet
    parts = [("laptop asleep", length(asleep)), ("not started after a restart", waited),
             ("chain unreachable", length(out_of_reach) - both), ("slow network", length(network) - counted)]
    rest = (b - a) - sum(n for _, n in parts)
    if rest >= GAP_S * 1_000_000_000 or not any(n for _, n in parts):
        restarted = any(n["kind"] == "restart" and a - slack <= n["at"] <= b for n in notes)
        parts.append(("restart" if restarted else "not recorded", rest))
    return [{"kind": k, "seconds": n // 1_000_000_000} for k, n in parts if n >= 1_000_000_000]


def traffic_record(now_ns: int) -> Optional[dict]:
    """What the validator and this API took from and gave to the network: today against the budget, and by the hour."""
    def state(name):
        try:
            return json.loads((DATA / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
    mine, api = state("traffic_state.json"), state("traffic_api_state.json")
    if not mine:
        return None
    hours: dict[str, dict] = {}
    for name in ("traffic.jsonl", "traffic_api.jsonl"):
        for r in json_lines(DATA / name)[-72:]:
            h = hours.setdefault(r["at"], {"at": r["at"], "sources": {}, "counts": {}, "interface": {"rx": 0, "tx": 0}})
            h["sources"].update(r.get("sources", {}))
            h["counts"].update(r.get("counts", {}))
            if r.get("interface") and name == "traffic.jsonl":
                h["interface"] = r["interface"]
    def split(s):
        return {k: {"rx": v[0], "tx": v[1], "requests": v[2], "local": k in traffic.LOCAL} for k, v in sorted(s["today"].items())}
    today = split(mine)
    if api and api.get("day") == mine.get("day"):
        today.update(split(api))
    spent = sum(v["rx"] + v["tx"] for k, v in today.items() if not v["local"] and k != "api_clients")
    listed = sorted(hours.values(), key=lambda h: h["at"])[-48:]
    cut = time.strftime("%Y-%m-%dT%H", time.gmtime(now_ns / 1e9 - 86400))
    last24 = sum(v["rx"] + v["tx"] for h in listed if h["at"][:13] >= cut for k, v in h["sources"].items()
                 if k not in traffic.LOCAL and k != "api_clients")
    return {"day": mine.get("day"), "budget_bytes": mine.get("budget"), "status": mine.get("status"),
            "used_today_bytes": spent, "today": today, "counts_today": mine.get("events_today", {}),
            "last_24h_bytes": last24, "hours": listed, "updated_s": mine.get("at")}


def socket_record() -> Optional[dict]:
    """The latest and highest of the socket counts ``scripts/keepawake.ps1`` takes every five minutes."""
    rows = [r for r in json_lines(DATA / "sockets.jsonl")[-2000:] if isinstance(r.get("services"), dict)]
    if not rows:
        return None
    host = lambda r: r.get("host_tcp", 0) + r.get("host_udp", 0)
    ours = lambda r: sum(r["services"].values())
    return {"latest": rows[-1], "most_host": max(map(host, rows)), "most_services": max(map(ours, rows)),
            "samples": len(rows), "since": rows[0].get("at"), "ports": 16384}


DAY_NS = 86_400 * 1_000_000_000


def daily_uptime(first: Optional[int], last: Optional[int], now: int, gaps: list[tuple[int, int, list[dict]]],
                 days: int = 7) -> list[dict]:
    """Up share of each of the last ``days`` UTC days, today up to ``now``. A day is counted from the first ledger entry
    if the ledger began inside it, and a stretch with no entry since the last one counts as down once it is a gap.
    A gap's parts are split between the days it covers in proportion to the time in each."""
    if not first:
        return []
    stretches = list(gaps)
    if now - last > GAP_S * 1_000_000_000:                      # silent since the last entry, and still is
        stretches.append((last, now, []))
    today = now - now % DAY_NS
    out = []
    for i in range(days - 1, -1, -1):
        start, end = today - i * DAY_NS, min(today - i * DAY_NS + DAY_NS, now)
        start = max(start, first)
        if end <= start:
            continue
        down, parts = 0, {}
        for a, b, kinds in stretches:
            share = max(0, min(b, end) - max(a, start))
            if share:
                down += share
                for p in kinds:
                    parts[p["kind"]] = parts.get(p["kind"], 0) + p["seconds"] * share / (b - a)
        out.append({"day": time.strftime("%Y-%m-%d", time.gmtime(start / 1e9)), "from_ms": start // 1_000_000,
                    "to_ms": end // 1_000_000, "up_fraction": round(1 - down / (end - start), 4),
                    "down_seconds": round(down / 1e9), "parts": [{"kind": k, "seconds": round(v)} for k, v in sorted(parts.items(), key=lambda kv: -kv[1]) if v >= 1],
                    "partial": end < today - i * DAY_NS + DAY_NS or start > today - i * DAY_NS})
    return out


@app.get("/v1/uptime")
def uptime():
    """Every stretch with no ledger entry for ``GAP_S``. The times come from the ledger and anyone
    can recompute them; the causes come from the operator's notes, the machine's own event log and the
    validator's record of when it could not reach the chain."""
    c = db("ledger.sqlite")
    first, last = c.execute("SELECT MIN(ts_ns), MAX(ts_ns) FROM ledger").fetchone()
    rows = c.execute("SELECT before, ts_ns FROM (SELECT ts_ns, LAG(ts_ns) OVER (ORDER BY seq) AS before FROM ledger) "
                     "WHERE ts_ns - before > ? ORDER BY ts_ns", (GAP_S * 1_000_000_000,)).fetchall()
    notes = uptime_notes()
    now = time.time_ns()
    since = chain_down_since(now)
    outages = [(n["at"], n["until"]) for n in notes if n["kind"] == "chain" and n["until"]]
    spans = outages + ([(since, now)] if since else [])
    slack = 120 * 1_000_000_000
    network = slow_stretches(network_samples())
    gaps = []
    for a, b in rows:
        parts = gap_parts(a, b, notes, spans, slack, network)
        gaps.append({"from_ms": a // 1_000_000, "to_ms": b // 1_000_000, "seconds": (b - a) // 1_000_000_000,
                     "parts": parts, "cause": gap_cause(a, b, notes, parts, slack)})
    tried = awake_outages(outages, [(a, b) for a, b in rows], notes, slack)
    span = (last - first) / 1e9 if first else 0
    down = sum(g["seconds"] for g in gaps)
    return {"since_ms": (first or 0) // 1_000_000, "until_ms": (last or 0) // 1_000_000, "gap_threshold_s": GAP_S,
            "gaps": gaps, "days": daily_uptime(first, last, now, [(a, b, g["parts"]) for (a, b), g in zip(rows, gaps)]),
            "down_seconds": down, "up_fraction": round(1 - down / span, 4) if span else None,
            "chain": {"unreachable_since_ms": since // 1_000_000 if since else None,
                      "outages": [{"from_ms": x // 1_000_000, "to_ms": y // 1_000_000, "seconds": (y - x) // 1_000_000_000}
                                  for x, y in tried]},
            "sockets": socket_record(), "network": network_record(now), "traffic": traffic_record(now)}


@app.get("/v1/replay")
def replay():
    sets = []
    for p in sorted(REPLAY_PUBLIC.glob("*.manifest.json")):
        m = json.loads(p.read_text())
        res = REPLAY_PUBLIC / p.name.replace(".manifest.json", ".results.json")
        sets.append({"set_id": m["set_id"], "mode": m.get("mode"), "count": m["count"], "commitment": m["commitment"],
                     "items": m["items"], "results": json.loads(res.read_text()) if res.exists() else None})
    return {"sets": sets, "note": "Replay sets are a benchmark only and carry no emission weight."}


@app.get("/v1/network")
def network():
    c = db()
    net = kv(c, "network")
    cfg = kv(c, "config")
    ws = [{**dict(r), "weights": json.loads(r["weights"])} for r in c.execute("SELECT * FROM weight_sets ORDER BY at_ns DESC LIMIT 20")]
    anchors = [dict(a) for a in c.execute("SELECT * FROM anchors ORDER BY at_ns DESC LIMIT 20")]
    counts = dict(c.execute("SELECT (SELECT COUNT(*) FROM items) items, (SELECT COUNT(*) FROM challenges) challenges, "
                            "(SELECT COUNT(*) FROM answers) answers, (SELECT COUNT(*) FROM rounds) rounds, "
                            "(SELECT COUNT(*) FROM excluded) excluded").fetchone())
    return {"network": net, "config": cfg, "weight_sets": ws, "anchors": anchors, "counts": counts,
            "emission": emission_split(c, time.time_ns()), "gate": gate_view(c)}


@app.get("/health")
def health():
    ok = (DATA / "validator.sqlite").exists()
    return {"ok": ok, "data": ok}
