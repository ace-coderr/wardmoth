"""Answers to a challenge that is still open are not published, so they cannot be copied."""
import time

import pytest
from fastapi import HTTPException

from api import app
from subnet.protocol.ledger import Ledger, verify_chain
from subnet.validator.store import Store

NS = 1_000_000_000


def test_the_public_ledger_stops_before_the_oldest_open_challenge(tmp_path, monkeypatch):
    store, ledger = Store(tmp_path / "validator.sqlite"), Ledger(tmp_path / "ledger.sqlite")
    monkeypatch.setattr(app, "DATA", tmp_path)
    now = time.time_ns()

    def challenge(cid: str, deadline: int) -> int:
        e = ledger.append("challenge", {"challenge": {"challenge_id": cid}, "asked": ["m"]})
        store.x("INSERT INTO challenges VALUES (?,?,?,?,?,?,?,?)", (cid, cid, 0, now, deadline, e.seq, 1, -1))
        ledger.append("prediction", {"challenge_id": cid, "miner_hotkey": "m", "p_ppm": 900000})
        return e.seq

    challenge("closed", now - 60 * NS)
    opened = challenge("open", now + 60 * NS)
    out = app.ledger(start=0, limit=100)
    assert [x["seq"] for x in out["entries"]] == list(range(opened + 1)) and out["live_head"]["seq"] == opened
    assert not [x for x in out["entries"] if x["body"].get("challenge_id") == "open"]

    # an answer to a closed challenge that lies beyond the public head is not served on its own either
    late_entry = ledger.append("prediction", {"challenge_id": "closed", "miner_hotkey": "n" * 48, "p_ppm": 1})
    with pytest.raises(HTTPException, match="published ledger"):
        app.ledger_prediction(challenge_id="closed", miner_hotkey="n" * 48)

    store.x("UPDATE challenges SET deadline_ns=? WHERE challenge_id='open'", (now - 60 * NS,))
    out = app.ledger(start=0, limit=100)
    assert out["live_head"]["seq"] == ledger.head()[0] and len(out["entries"]) == ledger.head()[0] + 1
    assert app.ledger_prediction(challenge_id="closed", miner_hotkey="n" * 48)["seq"] == late_entry.seq


def test_reads_from_other_threads_never_make_an_append_reuse_a_sequence_number(tmp_path):
    import threading
    ledger = Ledger(tmp_path / "l.sqlite")
    stop, errors = threading.Event(), []

    def read():
        while not stop.is_set():
            try:
                seq, _ = ledger.head()
                ledger.get(seq)
            except Exception as exc:
                errors.append(exc)

    readers = [threading.Thread(target=read) for _ in range(4)]
    for t in readers:
        t.start()
    try:
        for i in range(2500):
            ledger.append("void", {"challenge_id": str(i), "reason": "x"})
    finally:
        stop.set()
        for t in readers:
            t.join()
    assert not errors and ledger.head()[0] == 2499
    assert [e.seq for e in ledger.entries()] == list(range(2500)) and len(list(ledger.entries(5, 1200))) == 1200
