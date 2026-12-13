"""Answers to a challenge that is still open are not published, so they cannot be copied."""
import time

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

    store.x("UPDATE challenges SET deadline_ns=? WHERE challenge_id='open'", (now - 60 * NS,))
    out = app.ledger(start=0, limit=100)
    assert out["live_head"]["seq"] == ledger.head()[0] and len(out["entries"]) == ledger.head()[0] + 1
