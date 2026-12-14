"""Append-only, hash-chained prediction ledger.

Every challenge the validator issues, every prediction it receives, every label
it assigns (provisional, then any change at the final settlement) and every
round's scores is appended as one entry:

    hash = sha256(canonical_json({seq, kind, ts_ns, prev, body}))

where ``prev`` is the previous entry's hash (64 zeros for the first entry).
Changing, deleting or reordering any past entry changes every later hash,
so publishing the head (and anchoring it on chain) freezes the history.
Prediction entries also carry the miner's own signature, so a verifier
checks both that the chain is intact and that each answer really came from
the miner who is credited with it.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from .canonical import canonical_json, sha256_hex
from .models import Evidence, commitment_bytes, evidence_digest
from .signing import SignatureError, verify_commitment

GENESIS = "0" * 64
KINDS = ("challenge", "prediction", "label", "round", "final_label", "settlement", "void", "commit", "reveal", "excluded", "gate")


@dataclass(frozen=True)
class Entry:
    seq: int
    kind: str
    ts_ns: int
    prev: str
    body: dict
    hash: str

    def as_dict(self) -> dict:
        return {"seq": self.seq, "kind": self.kind, "ts_ns": self.ts_ns, "prev": self.prev,
                "body": self.body, "hash": self.hash}


def entry_hash(seq: int, kind: str, ts_ns: int, prev: str, body: dict) -> str:
    return sha256_hex(canonical_json({"seq": seq, "kind": kind, "ts_ns": ts_ns, "prev": prev, "body": body}))


def head_message(seq: int, head_hash: str) -> bytes:
    return f"wardmoth/1/ledger-head\n{seq}\n{head_hash}".encode()


# Entries written after a challenge that is still open may hold miners' answers to it, so nothing
# past that point is published or signed until the deadline (plus this margin) has gone by.
SEAL_MARGIN_NS = 5 * 1_000_000_000
OPEN_SEQ_SQL = "SELECT MIN(ledger_seq) AS seq FROM challenges WHERE deadline_ns >= ?"


class Ledger:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("""CREATE TABLE IF NOT EXISTS ledger (
            seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, ts_ns INTEGER NOT NULL,
            prev TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, body TEXT NOT NULL)""")
        # Refuse UPDATE/DELETE at the storage layer too.
        self._db.execute("""CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON ledger
            BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END""")
        self._db.execute("""CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON ledger
            BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END""")

    def head(self) -> tuple[int, str]:
        with self._lock:                 # one connection serves every thread: reads take turns with appends
            return self._head()

    def _head(self) -> tuple[int, str]:
        row = self._db.execute("SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
        return (row[0], row[1]) if row else (-1, GENESIS)

    def append(self, kind: str, body: dict, ts_ns: Optional[int] = None) -> Entry:
        if kind not in KINDS:
            raise ValueError(f"unknown ledger kind {kind}")
        canonical_json(body)  # validates: no floats, string keys
        with self._lock:
            # Take the file's write lock before reading the head, so a second process that appends
            # (two validators started by mistake) waits instead of claiming the same place.
            self._db.execute("BEGIN IMMEDIATE")
            try:
                seq, prev = self._head()
                seq += 1
                ts = ts_ns if ts_ns is not None else time.time_ns()
                h = entry_hash(seq, kind, ts, prev, body)
                self._db.execute("INSERT INTO ledger(seq, kind, ts_ns, prev, hash, body) VALUES (?,?,?,?,?,?)",
                                 (seq, kind, ts, prev, h, canonical_json(body).decode("utf-8")))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            return Entry(seq, kind, ts, prev, body, h)

    def entries(self, start: int = 0, limit: Optional[int] = None) -> Iterator[Entry]:
        import json
        left = limit
        while left is None or left > 0:
            with self._lock:             # read in pages so no statement stays open between yields
                rows = self._db.execute("SELECT seq, kind, ts_ns, prev, body, hash FROM ledger WHERE seq >= ? ORDER BY seq LIMIT ?",
                                        (start, 1000 if left is None else min(left, 1000))).fetchall()
            if not rows:
                return
            for seq, kind, ts, prev, body, h in rows:
                yield Entry(seq, kind, ts, prev, json.loads(body), h)
            start = rows[-1][0] + 1
            left = None if left is None else left - len(rows)

    def get(self, seq: int) -> Optional[Entry]:
        return next(self.entries(seq, 1), None) if seq >= 0 else None

    def find_prediction(self, challenge_id: str, miner_hotkey: str) -> Optional[Entry]:
        import json
        with self._lock:
            row = self._db.execute(
                "SELECT seq, kind, ts_ns, prev, body, hash FROM ledger WHERE kind='prediction' "
                "AND json_extract(body,'$.challenge_id')=? AND json_extract(body,'$.miner_hotkey')=?",
                (challenge_id, miner_hotkey)).fetchone()
        return Entry(row[0], row[1], row[2], row[3], json.loads(row[4]), row[5]) if row else None


def prediction_body(*, pred, validator_hotkey: str, received_ns: int, latency_ms: int) -> dict:
    return {
        "challenge_id": pred.challenge_id,
        "validator_hotkey": validator_hotkey,
        "miner_hotkey": pred.miner_hotkey,
        "abstain": pred.abstain,
        "p_ppm": int(round(pred.probability_malicious * 1_000_000)),
        "evidence": [{"signal": e.signal, "detail": e.detail, "weight_ppm": int(round(e.weight * 1e6))}
                     for e in pred.evidence],
        "model": pred.model,
        "signature": pred.signature,
        "received_ns": received_ns,
        "latency_ms": latency_ms,
    }


def verify_prediction_body(body: dict) -> None:
    ev = [Evidence(signal=e["signal"], detail=e["detail"], weight=e["weight_ppm"] / 1e6) for e in body["evidence"]]
    msg = commitment_bytes(
        challenge_id=body["challenge_id"], miner_hotkey=body["miner_hotkey"],
        validator_hotkey=body["validator_hotkey"], abstain=body["abstain"],
        probability=body["p_ppm"] / 1_000_000, evidence_sha256=evidence_digest(ev), model=body["model"],
    )
    verify_commitment(msg, body["signature"], body["miner_hotkey"])


@dataclass
class VerifyReport:
    ok: bool
    checked: int
    head_seq: int
    head_hash: str
    predictions_verified: int
    error: Optional[str] = None
    bad_seq: Optional[int] = None

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def verify_chain(entries: Iterable[dict | Entry], *, check_signatures: bool = True,
                 expect_prev: str = GENESIS, expect_seq: int = 0) -> VerifyReport:
    """Verify continuity, hashes and (optionally) every miner signature."""
    prev, seq, n, preds = expect_prev, expect_seq, 0, 0
    last_hash = expect_prev
    for e in entries:
        d = e.as_dict() if isinstance(e, Entry) else e
        if d["seq"] != seq:
            return VerifyReport(False, n, seq - 1, last_hash, preds, f"expected seq {seq}, got {d['seq']}", d["seq"])
        if d["prev"] != prev:
            return VerifyReport(False, n, seq - 1, last_hash, preds, "prev hash does not match", d["seq"])
        h = entry_hash(d["seq"], d["kind"], d["ts_ns"], d["prev"], d["body"])
        if h != d["hash"]:
            return VerifyReport(False, n, seq - 1, last_hash, preds, "entry hash mismatch (entry was altered)", d["seq"])
        if check_signatures and d["kind"] == "prediction":
            try:
                verify_prediction_body(d["body"])
                preds += 1
            except (SignatureError, KeyError) as exc:
                return VerifyReport(False, n, seq - 1, last_hash, preds, f"prediction signature: {exc}", d["seq"])
        prev, last_hash = h, h
        seq += 1
        n += 1
    return VerifyReport(True, n, seq - 1, last_hash, preds)
