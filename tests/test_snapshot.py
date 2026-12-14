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
