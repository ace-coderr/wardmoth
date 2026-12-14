"""Two-stage settlement: provisional scores at 12 h, final scores at day 7."""
import json
import pytest

from pathlib import Path

from groundtruth.labeler import Labeler
from groundtruth.osv import AdvisoryStore
from scripts import audit_rounds
from scripts import scenario_late_label as sc
from subnet.config import FINAL_HOURS, PROVISIONAL_HOURS
from subnet.protocol.ledger import Ledger, verify_chain
from subnet.scoring.engine import Answer, Item, Params, score_round, weights
from subnet.validator import settlement
from subnet.validator.store import Store

NS, HOUR, T0 = sc.NS, sc.HOUR, sc.T0


def test_the_windows_are_12_hours_and_7_days():
    assert (PROVISIONAL_HOURS, FINAL_HOURS) == (12, 168)


def test_late_label_honest_miner_is_credited_and_always_safe_is_not(tmp_path):
    out = sc.run(tmp_path)
    honest, safe = out["miners"][sc.HONEST], out["miners"][sc.SAFE]
    assert (out["malicious_at_12h"], out["malicious_at_day_7"], out["labels_changed"]) == (3, 4, 1)
    # at 12 h the honest flag on the late release looks like a false alarm ...
    assert honest["provisional_false_positives"] == 1 and honest["provisional_true_positives"] == 3
    # ... and at day 7 it is a catch, credited and not penalised
    assert honest["final_false_positives"] == 0 and honest["final_true_positives"] == 4
    assert honest["final_skill"] > honest["provisional_skill"]
    assert honest["ema_after_final"] > honest["ema_after_provisional"]
    # the miner that said "safe" about it loses at day 7
    assert safe["final_false_negatives"] == 4 and safe["final_skill"] < safe["provisional_skill"]
    assert safe["ema_after_final"] < safe["ema_after_provisional"]
    assert honest["ema_after_final"] > 0 > safe["ema_after_final"]
    # the EMA moved by exactly alpha * (final - provisional), and no extra round was counted
    alpha = Params().ema_alpha
    for m in (honest, safe):
        assert abs(m["ema_after_final"] - m["ema_after_provisional"]
                   - alpha * (m["final_skill"] - m["provisional_skill"])) < 1e-12
        assert m["rounds_counted"] == 1
    assert out["ledger_kinds"] == ["round", "final_label", "settlement"]


def test_settlement_runs_once_and_the_ledger_stays_valid(tmp_path):
    sc.run(tmp_path)
    store, ledger = Store(tmp_path / "validator.sqlite"), Ledger(tmp_path / "ledger.sqlite")
    before, head = settlement.miner_states(store), ledger.head()
    at = T0 + 400 * HOUR
    again = settlement.settle_rounds(store, ledger, Labeler(AdvisoryStore(tmp_path / "advisories.sqlite"),
                                     FINAL_HOURS * 3600, client=sc.NoTakedown()), Params(),
                                     final_s=FINAL_HOURS * 3600, synced_ns=at, now_ns=at)
    assert again == [] and settlement.miner_states(store) == before and ledger.head() == head
    assert verify_chain(ledger.entries(), check_signatures=False).ok
    last = list(ledger.entries())[-1].body["miners"][sc.HONEST]
    assert last["final_ppm"] > last["provisional_ppm"]


def test_one_round_is_not_enough_to_earn_weight(tmp_path):
    sc.run(tmp_path)
    states = settlement.miner_states(Store(tmp_path / "validator.sqlite"))
    assert weights(states, {}, {sc.HONEST: 1, sc.SAFE: 2}, 0, Params()) == {0: 1.0}


def test_no_final_settlement_before_day_7_or_without_a_fresh_advisory_sync(tmp_path):
    out = sc.run(tmp_path)          # builds and settles; reopen the round to try again
    store, ledger = Store(tmp_path / "validator.sqlite"), Ledger(tmp_path / "ledger.sqlite")
    assert out["settled_rounds"] == [1]
    store.x("UPDATE rounds SET final_ns=NULL, final_result=NULL")
    store.x("UPDATE items SET final_label=NULL, final_label_ns=NULL")
    labeler = Labeler(AdvisoryStore(tmp_path / "advisories.sqlite"), FINAL_HOURS * 3600, client=sc.NoTakedown())
    due = T0 + FINAL_HOURS * HOUR

    def settle(now_ns, synced_ns):
        return settlement.settle_rounds(store, ledger, labeler, Params(), final_s=FINAL_HOURS * 3600,
                                        synced_ns=synced_ns, now_ns=now_ns)

    assert settle(due - NS, due - NS) == []             # too early
    assert settle(due + NS, due - HOUR) == []           # advisory index not synced since the window closed
    assert settle(due + NS, due + NS) == [1]


def test_a_takedown_before_the_advisory_sets_the_label_time(tmp_path):
    """The label time is the earliest moment the answer was public, whichever source showed it."""
    index = AdvisoryStore(tmp_path / "a.sqlite")
    index.upsert(sc.advisory("evilpkg", T0 + 30 * HOUR))

    class TakenDown:
        def get(self, *a, **k):
            doc = {"versions": {"0.0.1-security": {}}, "time": {"0.0.1-security": "2026-11-30T05:33:20Z"}}
            return type("Response", (), {"status_code": 200, "json": lambda self: doc})()

    from groundtruth.osv import parse_ts, to_ns
    taken = to_ns(parse_ts("2026-11-30T05:33:20Z"))
    lab = Labeler(index, FINAL_HOURS * 3600, client=TakenDown()).label(
        ecosystem="npm", name="evilpkg", version="1.0.0", published_ns=taken - HOUR, now_ns=taken + 200 * HOUR)
    assert lab.label == 1 and lab.label_ns == taken


def test_an_advisory_arriving_while_a_release_waits_for_a_round_updates_it(tmp_path):
    store, ledger = Store(tmp_path / "v.sqlite"), Ledger(tmp_path / "l.sqlite")
    index = AdvisoryStore(tmp_path / "a.sqlite")
    for name in ("waiting", "clean"):
        store.x("INSERT INTO items(key, ecosystem, name, version, published_ns, label, label_ns, source) "
                "VALUES (?,?,?,?,?,?,?,?)", (sc.key(name), "npm", name, "1.0.0", T0, 0, T0 + 12 * HOUR, "feed"))
    index.upsert(sc.advisory("waiting", T0 + 30 * HOUR))
    labeler = Labeler(index, FINAL_HOURS * 3600, client=sc.NoTakedown())
    at = T0 + 31 * HOUR
    assert settlement.update_waiting_labels(store, ledger, labeler, final_s=FINAL_HOURS * 3600, now_ns=at) == 1
    row = store.one("SELECT label, label_ns FROM items WHERE key=?", (sc.key("waiting"),))
    assert (row["label"], row["label_ns"]) == (1, T0 + 30 * HOUR)      # the advisory's own time
    assert store.one("SELECT label FROM items WHERE key=?", (sc.key("clean"),))["label"] == 0


def test_a_takedown_older_than_the_release_is_ignored(tmp_path):
    class OldTakedown:
        def get(self, *a, **k):
            doc = {"versions": {"0.0.1-security": {}}, "time": {"0.0.1-security": "2026-01-01T00:00:00Z"}}
            return type("Response", (), {"status_code": 200, "json": lambda self: doc})()

    lab = Labeler(AdvisoryStore(tmp_path / "a.sqlite"), 3600, client=OldTakedown()).label(
        ecosystem="npm", name="reused-name", version="2.0.0", published_ns=T0, now_ns=T0 + 2 * HOUR)
    assert lab.label == 0


def test_a_rate_limited_registry_delays_the_label_instead_of_calling_it_benign(tmp_path):
    class RateLimited:
        def get(self, *a, **k):
            return type("Response", (), {"status_code": 429})()

    lab = Labeler(AdvisoryStore(tmp_path / "a.sqlite"), 3600, client=RateLimited()).label(
        ecosystem="npm", name="busy", version="1.0.0", published_ns=T0, now_ns=T0 + 2 * HOUR)
    assert lab.label is None


def test_round_results_are_stored_for_both_stages(tmp_path):
    sc.run(tmp_path)
    row = Store(tmp_path / "validator.sqlite").one("SELECT * FROM rounds")
    assert set(json.loads(row["result"])) == set(json.loads(row["final_result"])) == {sc.HONEST, sc.SAFE}
    assert row["ledger_seq"] is not None and row["final_ledger_seq"] > row["ledger_seq"]


def test_the_round_audit_checks_both_stages_and_catches_tampering(tmp_path):
    sc.run(tmp_path)
    quiet = lambda *_: None
    assert audit_rounds.audit(tmp_path, say=quiet) == []
    store = Store(tmp_path / "validator.sqlite")
    ema = settlement.miner_states(store)[sc.HONEST].ema
    store.x("UPDATE miner_state SET ema=ema+0.01 WHERE hotkey=?", (sc.HONEST,))       # a hand-edited average
    assert any("moving average" in v for v in audit_rounds.audit(tmp_path, say=quiet))
    store.x("UPDATE miner_state SET ema=? WHERE hotkey=?", (ema, sc.HONEST))
    # pretend the late release's answer was public before anyone was asked: the stored final scores stop reproducing
    store.x("UPDATE items SET final_label_ns=? WHERE key=?", (T0 + NS, sc.key(sc.LATE[0])))
    assert any("final" in v for v in audit_rounds.audit(tmp_path, say=quiet))


def test_a_correction_to_a_non_positive_score_never_turns_an_average_positive(tmp_path):
    """Provisional far below zero, final below zero: applied in full, the correction would leave a
    positive average made of rounds that never showed skill."""
    import json
    sc.run(tmp_path)
    store, ledger = Store(tmp_path / "validator.sqlite"), Ledger(tmp_path / "ledger.sqlite")
    result = json.loads(store.one("SELECT result FROM rounds WHERE round_id=1")["result"])
    result[sc.SAFE]["skill"] = -5.0                               # as if it had first scored far worse
    store.x("UPDATE rounds SET result=?, final_ns=NULL, final_ledger_seq=NULL WHERE round_id=1", (json.dumps(result),))
    store.x("UPDATE miner_state SET ema=-0.01 WHERE hotkey=?", (sc.SAFE,))
    at = T0 + 400 * HOUR
    assert settlement.settle_rounds(store, ledger, Labeler(AdvisoryStore(tmp_path / "advisories.sqlite"),
                                    FINAL_HOURS * 3600, client=sc.NoTakedown()), Params(),
                                    final_s=FINAL_HOURS * 3600, synced_ns=at, now_ns=at) == [1]
    final = json.loads(store.one("SELECT final_result FROM rounds WHERE round_id=1")["final_result"])[sc.SAFE]
    assert final["skill"] < 0 and final["adjustment"] == pytest.approx(0.01)
    assert settlement.miner_states(store)[sc.SAFE].ema == 0.0


def test_a_round_is_recomputed_under_the_rules_it_closed_with():
    """A miner that answers only the benign releases: the old baseline paid it, today's does not."""
    items = [Item(f"c{i}", 0, int(i < 3), 10**9, release=f"r{i}") for i in range(50)]
    answers = [Answer(f"c{i}", "m", 0.0, 1) for i in range(3, 50)]
    old, new = (settlement.rule_params(Params(), r) for r in ("skilled", settlement.rule_of(Params())))
    assert score_round(items, answers, ["m"], old).miners["m"].skill > 0.1
    assert score_round(items, answers, ["m"], new).miners["m"].skill <= 1e-9
    assert (old.min_sent, new.min_sent) == (0.0, Params().min_sent)


def test_a_correction_never_lifts_an_average_out_of_a_score_that_was_not_positive():
    assert settlement.corrected(-0.01, -5.0, -1.0, 0.25) == 0.0
    assert settlement.corrected(0.2, -0.5, -0.1, 0.25) == 0.2
    assert settlement.corrected(-0.01, -0.5, 0.5, 0.25) == pytest.approx(0.24)
    assert settlement.corrected(0.2, 0.4, -0.4, 0.25) == pytest.approx(0.0)
