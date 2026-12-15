"""The exported copy of the dashboard never claims a time at which nothing was running."""
import json

from scripts import export_snapshot as snap

NS = 1_000_000_000


class Api:
    """Answers the calls export makes, for a validator that last reported at ``updated_ns``."""

    def __init__(self, updated_ns):
        self.net = {"network": {"netuid": 705, "block": 10, "updated_ns": updated_ns, "neurons": []}, "counts": {}}

    def get(self, url, params=None):
        path = url.split("/v1/", 1)[1]
        body = {"network": self.net, "rounds": {"rounds": []}, "feed": {"items": []},
                "ledger": {"live_head": {"seq": 0}, "signed_head": {"seq": 0}, "entries": []}}.get(path, {})

        class R:
            text = json.dumps(body)

            def raise_for_status(self):
                pass
        return R()


def test_nothing_is_written_when_the_validator_is_not_running(tmp_path):
    now = 2_000 * NS
    assert snap.export("http://x", tmp_path / "site", client=Api(now - 3600 * NS), now_ns=now) is None
    assert not (tmp_path / "site").exists()


def test_last_live_is_the_validators_time_and_the_copy_cannot_call_a_live_api(tmp_path):
    now = 2_000 * NS
    meta = snap.export("http://x", tmp_path, client=Api(now - 60 * NS), now_ns=now)
    assert meta["last_live_ms"] == (now - 60 * NS) // 1_000_000 < meta["exported_ms"]
    assert 'snapshot: "data/snapshot"' in (tmp_path / "config.js").read_text()
    assert "api:" not in (tmp_path / "config.js").read_text()
    history = (tmp_path / "data" / "snapshot" / "history.jsonl").read_text().splitlines()
    assert len(history) == 1 and json.loads(history[0])["netuid"] == 705


def test_uptime_lists_every_gap_in_the_ledger_with_its_cause(tmp_path, monkeypatch):
    import sqlite3
    from api import app as api
    c = sqlite3.connect(tmp_path / "ledger.sqlite")
    c.execute("CREATE TABLE ledger (seq INTEGER PRIMARY KEY, kind TEXT, ts_ns INTEGER, prev TEXT, hash TEXT, body TEXT)")
    start = 1_797_156_000 * NS
    for seq, at in enumerate([0, 60, 90, 3690, 3700]):
        c.execute("INSERT INTO ledger VALUES (?,?,?,?,?,?)", (seq, "x", start + at * NS, "", "", ""))
    c.commit()
    notes = tmp_path / "notes.json"
    notes.write_text(json.dumps([{"at": "2026-12-13T10:01:40Z", "cause": "asleep"}]))
    monkeypatch.setattr(api, "DATA", tmp_path)
    monkeypatch.setattr(api, "UPTIME_NOTES", notes)
    u = api.uptime()
    assert [(g["seconds"], g["cause"]) for g in u["gaps"]] == [(3600, "asleep")]
    assert u["down_seconds"] == 3600 and u["up_fraction"] == round(1 - 3600 / 3700, 4)
    # the machine's own log joins in, in time order; a torn line is skipped
    (tmp_path / "power.jsonl").write_text('{"at": "2026-12-13T11:00:00Z", "cause": "woke."}\r\n{"at": "2026-12')
    assert [g["cause"] for g in api.uptime()["gaps"]] == ["asleep woke."]


def test_uptime_tells_a_chain_outage_from_a_sleeping_laptop(tmp_path, monkeypatch):
    import sqlite3
    from api import app as api
    start = 1_797_156_000 * NS                                   # 2026-12-13T10:00:00Z
    c = sqlite3.connect(tmp_path / "ledger.sqlite")
    c.execute("CREATE TABLE ledger (seq INTEGER PRIMARY KEY, kind TEXT, ts_ns INTEGER, prev TEXT, hash TEXT, body TEXT)")
    for seq, at in enumerate([0, 60, 7260, 7300]):               # silent from 10:01 to 12:01
        c.execute("INSERT INTO ledger VALUES (?,?,?,?,?,?)", (seq, "x", start + at * NS, "", "", ""))
    c.commit()
    notes = tmp_path / "notes.json"
    notes.write_text(json.dumps([{"at": "2026-12-13T09:50:00Z", "until": "2026-12-13T10:31:00Z", "kind": "chain", "cause": "no chain."}]))
    (tmp_path / "power.jsonl").write_text('{"at": "2026-12-13T10:31:00Z", "kind": "sleep", "cause": "slept."}\n'
                                          '{"at": "2026-12-13T12:01:00Z", "kind": "wake", "cause": "woke."}\n')
    (tmp_path / "sockets.jsonl").write_text('{"at": "a", "host_tcp": 900, "host_udp": 40, "services": {"miners": 30}}\n'
                                            '{"at": "b", "host_tcp": 100, "host_udp": 4, "services": {"miners": 9}}\n')
    monkeypatch.setattr(api, "DATA", tmp_path)
    monkeypatch.setattr(api, "UPTIME_NOTES", notes)
    u = api.uptime()
    gap, = u["gaps"]
    assert {p["kind"]: p["seconds"] for p in gap["parts"]} == {"chain unreachable": 1800, "laptop asleep": 5400}
    assert gap["cause"] == "no chain. slept. woke."
    assert u["chain"]["unreachable_since_ms"] is None and [o["seconds"] for o in u["chain"]["outages"]] == [2460]
    assert u["sockets"]["latest"]["at"] == "b" and u["sockets"]["most_host"] == 940 and u["sockets"]["most_services"] == 30

    store = sqlite3.connect(tmp_path / "validator.sqlite")       # an outage the validator is still in
    store.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
    store.execute("INSERT INTO kv VALUES ('chain', ?)", (json.dumps({"down_since_ns": start}),))
    store.commit()
    assert api.uptime()["chain"]["unreachable_since_ms"] == start // 1_000_000


def test_a_chain_outage_does_not_stop_publishing(tmp_path):
    """The validator keeps writing its ledger without the chain, so the copy stays current."""
    now = 2_000 * NS

    class Offline(Api):
        def get(self, url, params=None):
            r = super().get(url, params)
            if url.endswith("/v1/uptime"):
                r.text = json.dumps({"until_ms": (now - 30 * NS) // 1_000_000})
            return r

    meta = snap.export("http://x", tmp_path, client=Offline(now - 3600 * NS), now_ns=now)
    assert meta["last_live_ms"] == (now - 30 * NS) // 1_000_000



def test_uptime_names_a_slow_network_apart_from_sleep_and_chain_outages(tmp_path, monkeypatch):
    import datetime
    import sqlite3
    from api import app as api
    start = 1_797_156_000 * NS                                   # 2026-12-13T10:00:00Z
    c = sqlite3.connect(tmp_path / "ledger.sqlite")
    c.execute("CREATE TABLE ledger (seq INTEGER PRIMARY KEY, kind TEXT, ts_ns INTEGER, prev TEXT, hash TEXT, body TEXT)")
    for seq, at in enumerate([0, 60, 660, 700]):                 # silent from 10:01 to 10:11
        c.execute("INSERT INTO ledger VALUES (?,?,?,?,?,?)", (seq, "x", start + at * NS, "", "", ""))
    c.commit()
    stamp = lambda s: datetime.datetime.fromtimestamp(start // NS + s, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    timings = [(0, 40, 300), (60, 1500, 300), (120, None, None), (180, 40, 4000), (240, 40, 300),   # one stretch of three
               (300, 2000, 900), (360, 2000, 900), (420, 40, None), (480, 40, None), (540, 40, None)]
    (tmp_path / "network.jsonl").write_text("".join(json.dumps({"at": stamp(s), "dns_ms": d, "chain_ms": ch}) + "\n"
                                                    for s, d, ch in timings) + '{"at": "2026-12')
    monkeypatch.setattr(api, "DATA", tmp_path)
    monkeypatch.setattr(api, "UPTIME_NOTES", tmp_path / "none.json")
    u = api.uptime()
    # two slow timings are not a stretch, and an endpoint failing behind quick lookups is not the network
    assert [(x["from_ms"], x["seconds"]) for x in u["network"]["slow"]] == [(start // 1_000_000 + 60_000, 180)]
    gap, = u["gaps"]
    assert {p["kind"]: p["seconds"] for p in gap["parts"]} == {"slow network": 180, "not recorded": 420}
    assert u["network"]["latest"]["chain_ms"] is None and u["network"]["slow_since_ms"] is None


def test_nothing_is_exported_while_publishing_is_on_hold(tmp_path, monkeypatch):
    hold = tmp_path / "hold-publishing"
    monkeypatch.setattr(snap, "HOLD", hold)
    monkeypatch.setattr(snap, "export", lambda *a, **k: {"block": 1, "ledger_seq": 1, "counts": {}})
    monkeypatch.setattr("sys.argv", ["export_snapshot", "--out", str(tmp_path / "site")])
    assert snap.main() == 0
    hold.write_text("")
    assert snap.main() == 3
