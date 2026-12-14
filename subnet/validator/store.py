"""Validator working state (SQLite). The ledger is the tamper-evident record;
this store is the index the validator and the public API query."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
  key TEXT PRIMARY KEY, ecosystem TEXT, name TEXT, version TEXT, published_ns INTEGER,
  first_seen_ns INTEGER, release TEXT, first_publish INTEGER,
  label INTEGER, label_ns INTEGER, label_sources TEXT, labelled_at_ns INTEGER, round_id INTEGER);
CREATE INDEX IF NOT EXISTS items_open ON items(label, round_id);
CREATE TABLE IF NOT EXISTS challenges (
  challenge_id TEXT PRIMARY KEY, item_key TEXT, stage INTEGER, issued_ns INTEGER, deadline_ns INTEGER,
  ledger_seq INTEGER, miners INTEGER, answers INTEGER);
CREATE INDEX IF NOT EXISTS challenges_item ON challenges(item_key);
CREATE TABLE IF NOT EXISTS schedule (
  item_key TEXT, stage INTEGER, due_ns INTEGER, done INTEGER DEFAULT 0, PRIMARY KEY(item_key, stage));
CREATE INDEX IF NOT EXISTS schedule_due ON schedule(done, due_ns);
CREATE TABLE IF NOT EXISTS answers (
  challenge_id TEXT, miner_hotkey TEXT, uid INTEGER, p REAL, abstain INTEGER, received_ns INTEGER,
  latency_ms INTEGER, model TEXT, evidence TEXT, ledger_seq INTEGER, PRIMARY KEY(challenge_id, miner_hotkey));
CREATE TABLE IF NOT EXISTS failures (
  challenge_id TEXT, miner_hotkey TEXT, reason TEXT, at_ns INTEGER);
CREATE TABLE IF NOT EXISTS rounds (
  round_id INTEGER PRIMARY KEY, closed_ns INTEGER, n_items INTEGER, n_releases INTEGER, n_positives INTEGER,
  base_rate REAL, result TEXT, weights TEXT, ledger_head TEXT);
CREATE TABLE IF NOT EXISTS miner_state (hotkey TEXT PRIMARY KEY, ema REAL, rounds INTEGER, uid INTEGER);
CREATE TABLE IF NOT EXISTS weight_sets (at_ns INTEGER, block INTEGER, weights TEXT, ok INTEGER, detail TEXT);
CREATE TABLE IF NOT EXISTS anchors (at_ns INTEGER, seq INTEGER, hash TEXT, ok INTEGER, detail TEXT);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
-- releases with nothing to run (feeds/inert.py): never scored, listed in the ledger
CREATE TABLE IF NOT EXISTS excluded (key TEXT PRIMARY KEY, reason TEXT, at_ns INTEGER);
-- one row per miner per evaluation of the real-world gate (gating.py)
CREATE TABLE IF NOT EXISTS gate (at_ns INTEGER, hotkey TEXT, releases INTEGER, positives INTEGER, auc REAL, p REAL,
  passed INTEGER, originality REAL, ledger_seq INTEGER, PRIMARY KEY(at_ns, hotkey));
CREATE TABLE IF NOT EXISTS miner_state_synthetic (hotkey TEXT PRIMARY KEY, ema REAL, rounds INTEGER, uid INTEGER);
-- labels of synthetic challenges, private until the challenge deadline has passed
CREATE TABLE IF NOT EXISTS sealed (
  item_key TEXT PRIMARY KEY, label INTEGER, template TEXT, salt TEXT, artifact_sha256 TEXT, commitment TEXT,
  base_key TEXT, created_ns INTEGER, revealed_ns INTEGER);
"""


class Store:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")   # an fsync per insert stalls the loops on a slow disk
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(items)")}
        if "source" not in cols:   # 'feed' = sampled by the validator, 'api' = requested through /v1/check
            self.db.execute("ALTER TABLE items ADD COLUMN source TEXT DEFAULT 'feed'")
        # final settlement (see settlement.py): columns added to databases made before it
        for table, added in (("items", ("final_label INTEGER", "final_label_ns INTEGER", "final_sources TEXT")),
                             ("rounds", ("ledger_seq INTEGER", "final_ns INTEGER", "final_n_items INTEGER",
                                         "final_n_positives INTEGER", "final_base_rate REAL", "final_changed INTEGER",
                                         "final_result TEXT", "final_ledger_seq INTEGER", "pool TEXT DEFAULT 'real'", "rule TEXT DEFAULT 'all'"))):
            have = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            for column in added:
                if column.split()[0] not in have:
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
        self.lock = threading.RLock()

    def x(self, q: str, args: tuple = ()) -> sqlite3.Cursor:
        with self.lock:
            return self.db.execute(q, args)

    def rows(self, q: str, args: tuple = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(q, args).fetchall()]

    def one(self, q: str, args: tuple = ()) -> Optional[dict]:
        r = self.rows(q, args)
        return r[0] if r else None

    def get(self, k: str, default: Any = None) -> Any:
        r = self.one("SELECT v FROM kv WHERE k=?", (k,))
        return json.loads(r["v"]) if r else default

    def put(self, k: str, v: Any) -> None:
        self.x("INSERT OR REPLACE INTO kv VALUES (?,?)", (k, json.dumps(v)))
