"""Running on a laptop: one process for the miners, and a validator that survives stops, sleep and hangs."""
import json
import socket
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from subnet import chain, netprobe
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


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def test_the_chain_client_backs_off_with_jitter_and_reports_the_outage(monkeypatch):
    made, told, clock = [], [], Clock()
    monkeypatch.setattr(chain.bt, "Subtensor", lambda first, fallback_endpoints=None: made.append((first, fallback_endpoints)) or "client")
    link = chain.Chain("test", base_s=5, cap_s=300, clock=clock, rand=lambda: 1.0,
                       on_change=lambda since, up: told.append(up is None))

    def down(sub):
        raise TimeoutError("no handshake")

    waits = []
    for _ in range(9):
        with pytest.raises(TimeoutError):
            link.call(down)
        waits.append(link.retry_at - clock.now)
        with pytest.raises(chain.ChainUnreachable):             # too soon: fails at once, the chain is not asked
            link.call(lambda sub: pytest.fail("asked during the backoff"))
        clock.now = link.retry_at
    assert waits == [5, 10, 20, 40, 80, 160, 300, 300, 300]
    assert told == [True] and made == [(chain.TESTNET_ENDPOINTS[0], None)]      # one outage, one client
    assert link.call(lambda sub: sub) == "client" and told == [True, False]
    assert link.failures == 0 and link.down_since_ns is None

    link.rand = lambda: 0.0                                     # jitter takes off up to half
    with pytest.raises(TimeoutError):
        link.call(down)
    assert link.retry_at - clock.now == 2.5


def test_an_error_answered_by_the_chain_is_not_an_outage(monkeypatch):
    monkeypatch.setattr(chain.bt, "Subtensor", lambda first, fallback_endpoints=None: "client")
    link = chain.Chain("ws://127.0.0.1:9944")

    def refused(sub):
        raise RuntimeError("set weights failed: rate limit")

    with pytest.raises(RuntimeError):
        link.call(refused)
    assert link.failures == 0 and link.down_since_ns is None and link.call(lambda sub: sub) == "client"


def test_an_unreachable_chain_does_not_stop_the_validator(tmp_path, monkeypatch):
    def client(first, fallback_endpoints=None):
        return SimpleNamespace(subnets=SimpleNamespace(metagraph=lambda netuid: (_ for _ in ()).throw(ConnectionError("down"))))

    monkeypatch.setattr(chain.bt, "Subtensor", client)
    v = validator(tmp_path)
    v.cfg, v.hotkey, v.peers, v._link = SimpleNamespace(endpoint="test", netuid=705, data_dir=tmp_path), "me", [], None
    v.first_peers()                                             # never seen the chain: starts, with nobody to ask
    assert v.miners() == []
    v.store.put("network", {"owner_uid": 0, "neurons": [
        {"uid": 2, "hotkey": "miner", "coldkey": "c", "axon": "10.0.0.1:8201", "validator_permit": False, "stake": 0.0},
        {"uid": 1, "hotkey": "me", "coldkey": "c", "axon": None, "validator_permit": True, "stake": 1.0}]})
    v.first_peers()
    assert [p.hotkey for p in v.miners()] == ["miner"]
    assert v.store.get("chain")["down_since_ns"] == v._link.down_since_ns


def test_only_an_outage_that_lasts_is_logged(tmp_path):
    v = validator(tmp_path)
    v.cfg = SimpleNamespace(data_dir=tmp_path)
    start = 1_797_156_000 * 1_000_000_000
    v.chain_changed(start, start + 30 * 1_000_000_000)          # one missed handshake
    assert not (tmp_path / "chain.jsonl").exists()
    v.chain_changed(start, None)
    assert v.store.get("chain") == {"down_since_ns": start}
    v.chain_changed(start, start + 600 * 1_000_000_000)
    line = json.loads((tmp_path / "chain.jsonl").read_text())
    assert line["kind"] == "chain" and line["at"] < line["until"] and v.store.get("chain") == {}


def test_a_service_that_keeps_dying_is_restarted_less_and_less_often():
    script = (Path(__file__).resolve().parents[1] / "scripts" / "testnet.sh").read_text()
    fn = script[script.index("restart_delay() {"):script.index("supervise() {")]
    out = subprocess.run(["bash", "-c", fn + "for n in 0 1 2 3 4 5 9 40; do restart_delay $n; done"],
                         capture_output=True, text=True, check=True).stdout.split()
    assert [int(x) for x in out] == [0, 30, 60, 120, 240, 300, 300, 300]


def supervise(tmp_path, stubs: str, passes: int) -> str:
    """The supervisor's own loop, run under ``set -u`` as the real script is, with the services stubbed."""
    script = (Path(__file__).resolve().parents[1] / "scripts" / "testnet.sh").read_text()
    loop = script[script.index("restart_delay() {"):script.index("socket_counts() {")]
    prelude = f"""set -u
PIDS='{tmp_path}'; NET='{tmp_path}'; SERVICES=(svc); NETUID=1; EXT_IP=x; clock=100000; passes=0
date() {{ case "$1" in +%s) echo $clock ;; *) echo at ;; esac; }}
keep_awake() {{ :; }}
stop_one() {{ rm -f "$PIDS/$1"; }}
start_svc() {{ echo "start $(( clock - 100000 ))"; touch "$PIDS/svc"; }}
sleep() {{ clock=$(( clock + $1 )); passes=$(( passes + 1 )); [ $passes -lt {passes} ] || exit 0; }}
"""
    r = subprocess.run(["bash", "-c", prelude + loop + stubs + "\nsupervise"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and not r.stderr, r.stderr
    return r.stdout


def test_the_supervisor_waits_longer_after_each_crash(tmp_path):
    out = supervise(tmp_path, "alive() { return 1; }", 40)          # it dies at once, every time
    starts = [int(x.split()[1]) for x in out.splitlines() if x.startswith("start ")]
    assert [b - a for a, b in zip(starts, starts[1:])][:6] == [30, 60, 120, 240, 300, 300]


def test_the_supervisor_runs_past_a_healthy_service_and_restarts_a_stuck_one(tmp_path):
    out = supervise(tmp_path, 'alive() { [ -f "$PIDS/$1" ]; }\nhealthy() { [ $clock -lt 100400 ]; }', 25)
    assert "failed three health checks" in out and out.count("start ") >= 2


def test_a_service_held_on_purpose_is_not_started_by_the_supervisor_until_released(tmp_path):
    (tmp_path / "hold-svc").write_text("2026-12-17T10:11:13Z")
    out = supervise(tmp_path, "alive() { return 1; }", 12)
    assert "start " not in out                                      # held: twelve passes and not one start
    (tmp_path / "hold-svc").unlink()
    assert "start " in supervise(tmp_path, "alive() { return 1; }", 3)


def test_a_held_service_is_not_launched_and_a_released_one_is(tmp_path):
    script = (Path(__file__).resolve().parents[1] / "scripts" / "testnet.sh").read_text()
    fn = script[script.index("launch() {"):script.index("stop_one() {")]
    run = (f"PIDS='{tmp_path}'; NET='{tmp_path}'; LOGS='{tmp_path}'; alive() {{ return 1; }}\n" + fn +
           "touch \"$NET/hold-svc\"; launch svc sleep 0.1; [ -f \"$PIDS/svc\" ] && echo started-while-held\n"
           "rm \"$NET/hold-svc\"; launch svc sleep 0.1; [ -f \"$PIDS/svc\" ] && echo started-after-release")
    out = subprocess.run(["bash", "-c", run], capture_output=True, text=True, timeout=20).stdout
    assert "started-while-held" not in out and "started-after-release" in out


def test_a_slow_chain_call_does_not_hold_up_another(monkeypatch):
    monkeypatch.setattr(chain.bt, "Subtensor", lambda first, fallback_endpoints=None: "client")
    link = chain.Chain("test")
    release, inside = threading.Event(), threading.Event()

    def slow(sub):
        inside.set()
        assert release.wait(20)
        return "slow"

    worker = threading.Thread(target=link.call, args=(slow,), daemon=True)
    worker.start()
    assert inside.wait(5)
    assert link.call(lambda sub: "quick") == "quick"      # answered while the submission is still waiting
    release.set()
    worker.join(5)



def test_the_network_probe_times_a_lookup_and_a_websocket_upgrade():
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def answer(reply):
        conn, _ = server.accept()
        with conn:
            conn.recv(1024)
            conn.sendall(reply)

    for reply, up in ((b"HTTP/1.1 101 Switching Protocols\r\n\r\n", True), (b"HTTP/1.1 503 Busy\r\n\r\n", False)):
        worker = threading.Thread(target=answer, args=(reply,), daemon=True)
        worker.start()
        out = netprobe.probe(f"ws://127.0.0.1:{port}", timeout=5)
        worker.join(5)
        assert out["dns_ms"] is not None and (out["chain_ms"] is not None) == up
    server.close()
    assert netprobe.probe(f"ws://127.0.0.1:{port}", timeout=2)["chain_ms"] is None      # nothing listens now
    assert netprobe.probe("wss://no-such-name.invalid:443") == {"dns_ms": None, "chain_ms": None}


def ensure(tmp_path, stubs: str, limit: int = 4) -> subprocess.CompletedProcess:
    script = (Path(__file__).resolve().parents[1] / "scripts" / "testnet.sh").read_text()
    fn = script[script.index("ensure_up() {"):script.index("stop_all() {")]
    run = (f"NET='{tmp_path}'; REPO_ROOT=/x; SERVICES=(api miners validator); ENSURE_POLL=1\n"
           f"alive() {{ [ -f '{tmp_path}'/up-$1 ]; }}\n" + stubs + "\n" + fn + f"\nensure_up {limit}")
    return subprocess.run(["bash", "-c", run], capture_output=True, text=True, timeout=30)


def test_ensure_returns_once_the_supervisor_and_all_three_services_run(tmp_path):
    started = f"launch() {{ echo $1 >> '{tmp_path}'/launches; touch '{tmp_path}'/up-supervisor '{tmp_path}'/up-api '{tmp_path}'/up-miners '{tmp_path}'/up-validator; }}"
    r = ensure(tmp_path, started)
    assert r.returncode == 0 and "up after" in r.stdout and "started 1 times" in r.stdout


def test_ensure_starts_the_supervisor_again_when_it_dies_and_says_what_is_missing_when_it_cannot(tmp_path):
    # the first start leaves a supervisor that is gone one second later; the second start works
    flaky = (f"launch() {{ echo x >> '{tmp_path}'/launches; if [ \"$(wc -l < '{tmp_path}'/launches)\" -ge 2 ]; "
             f"then touch '{tmp_path}'/up-supervisor '{tmp_path}'/up-api '{tmp_path}'/up-miners '{tmp_path}'/up-validator; fi; }}")
    r = ensure(tmp_path, flaky, limit=10)
    assert r.returncode == 0 and "started 2 times" in r.stdout
    never = ensure(tmp_path / "x", "launch() { :; }", limit=3) if (tmp_path / "x").mkdir() is None else None
    assert never.returncode == 1 and "FAILED after 3 s: not running: supervisor api miners validator" in never.stdout


def test_a_held_service_is_not_waited_for(tmp_path):
    (tmp_path / "hold-validator").write_text("x")
    fine = f"launch() {{ touch '{tmp_path}'/up-supervisor '{tmp_path}'/up-api '{tmp_path}'/up-miners; }}"
    assert ensure(tmp_path, fine).returncode == 0
