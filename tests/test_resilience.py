"""Running on a laptop: one process for the miners, and a validator that survives stops, sleep and hangs."""
import threading
from types import SimpleNamespace

import pytest

from subnet.miner import host
from subnet.protocol.ledger import Ledger, verify_chain
from subnet.validator import main
from subnet.validator.main import STUCK_AFTER_S, Validator
from subnet.validator.store import Store


def validator(tmp_path) -> Validator:
    v = object.__new__(Validator)          # no chain: only the state these methods use
    v.store, v.ledger, v.busy = Store(tmp_path / "validator.sqlite"), Ledger(tmp_path / "ledger.sqlite"), {}
    return v


def test_a_challenge_cut_short_by_a_stop_is_voided_on_restart(tmp_path):
    v = validator(tmp_path)
    for cid, answers in (("a" * 64, -1), ("b" * 64, 5)):
        v.store.x("INSERT INTO challenges VALUES (?,?,?,?,?,?,?,?)", (cid, "npm:x@1", 0, 1, 2, 0, 6, answers))
    v.store.x("INSERT INTO schedule(item_key, stage, due_ns, done) VALUES ('npm:y@1', 0, 1, 2)")
    v.resume()
    left = {r["challenge_id"][0]: r["answers"] for r in v.store.rows("SELECT * FROM challenges")}
    assert left == {"a": -2, "b": 5}                       # the finished one is untouched
    assert v.store.one("SELECT done FROM schedule")["done"] == 0       # the unsent one is requeued
    entries = list(v.ledger.entries())
    assert [(e.kind, e.body["challenge_id"][0]) for e in entries] == [("void", "a")]     # said so, publicly
    assert verify_chain(iter(entries), check_signatures=False).ok


def test_only_a_loop_past_its_limit_counts_as_stuck(tmp_path):
    v = validator(tmp_path)
    assert v.stuck(10_000.0) is None
    v.busy["weights"] = 10_000.0 - STUCK_AFTER_S["weights"] + 1
    assert v.stuck(10_000.0) is None
    v.busy["anchor"] = 10_000.0 - STUCK_AFTER_S["anchor"] - 1
    assert v.stuck(10_000.0) == "anchor"


def test_the_twin_runs_on_the_honest_miners_detector():
    roster = [("w6", "twin", 8206), ("w1", "honest", 8201), ("w4", "leech", 8204)]
    wallets = {n: SimpleNamespace(hotkey=SimpleNamespace(ss58_address=f"hk-{n}")) for n, _, _ in roster}
    built = host.strategies_for(roster, wallets, "http://api")
    assert built["w6"].inner is built["w1"]                 # one detector, one cache
    assert built["w4"].victim == "hk-w1" and built["w4"].api == "http://api"


def test_a_backlog_after_a_pause_is_not_fired_all_at_once(tmp_path):
    v = validator(tmp_path)
    now = 10**18
    old = now - (main.LATE_AFTER_S + 60) * main.NS
    def add(key, source, due):
        v.store.x("INSERT INTO items(key, source) VALUES (?,?)", (key, source))
        v.store.x("INSERT INTO schedule(item_key, stage, due_ns) VALUES (?,0,?)", (key, due))
    for i in range(50):
        add(f"npm:stale-{i}@1.0.0", "feed", old)
        add(f"npm:fresh-{i}@1.0.0", "feed", now - main.NS)
    add("npm:sealed@1.0.0", "synthetic", old)
    taken = v.take_due(now, main.MAX_OPEN)
    assert len(taken) == main.MAX_OPEN and taken[0]["item_key"] == "npm:sealed@1.0.0"
    assert not any("stale" in d["item_key"] for d in taken)
    assert v.take_due(now, 0) == []
    left = v.store.one("SELECT COUNT(*) c FROM schedule WHERE done=0")["c"]
    assert left == 50 - (main.MAX_OPEN - 1)


def test_an_unreachable_chain_does_not_stop_the_validator(tmp_path, monkeypatch):
    def down(endpoint):
        raise ConnectionError("no handshake")

    monkeypatch.setattr(main.bt, "Subtensor", down)
    v = validator(tmp_path)
    v.cfg, v.hotkey, v.peers = SimpleNamespace(endpoint="test", netuid=705), "me", []
    v._sub, v._sub_lock = None, threading.Lock()
    with pytest.raises(ConnectionError):                 # never connected: nobody to ask, so fail as before
        v.first_peers()
    v.store.put("network", {"owner_uid": 0, "neurons": [
        {"uid": 2, "hotkey": "miner", "coldkey": "c", "axon": "10.0.0.1:8201", "validator_permit": False, "stake": 0.0},
        {"uid": 1, "hotkey": "me", "coldkey": "c", "axon": None, "validator_permit": True, "stake": 1.0}]})
    v.first_peers()
    assert [p.hotkey for p in v.miners()] == ["miner"]
    with pytest.raises(ConnectionError):                 # and the next chain call tries again
        v.chain()
    monkeypatch.setattr(main.bt, "Subtensor", lambda endpoint: "connected")
    assert v.chain() == "connected"

