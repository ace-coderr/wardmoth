"""The gate projection's pieces: who counts as one event, when a validator is up, what it looked at."""
from __future__ import annotations

import random

from scripts import measure_gate_projection as gp

H, D = gp.HOUR, gp.DAY


def row(name, at, public, first=1, publisher=None, prior=0):
    return [name, "1.0.0", at, public, first, prior, 0, publisher, None, None, None, None]


def test_a_campaign_with_numbered_names_is_one_event():
    rows = [row(f"evil-{i}", 1000 + i, 5000) for i in range(5)] + [row("other-thing", 1000, 5000, publisher="p")]
    assert gp.distinct(rows) == 2                 # evil-0..4 share a stem, and 'hour' groups the unknown publishers


def test_the_same_publisher_joins_unrelated_names():
    rows = [row("aaa-lib", 0, 9, publisher="mallory"), row("zzz-tool", 7 * D, 8 * D, publisher="mallory"), row("solo", 3 * D, 4 * D, publisher="x")]
    assert gp.distinct(rows) == 2


def test_removed_malware_with_no_publisher_is_grouped_by_hour():
    same_hour = [row(f"pkg{chr(97 + i)}", 100 * H + i * 60, 200 * H) for i in range(4)]
    other_hour = [row("zeta", 103 * H, 200 * H)]
    assert gp.distinct(same_hour + other_hour) == 2


def test_the_schedule_says_when_it_is_up_and_when_it_is_back():
    s = gp.Schedule([(0, 10), (30, 40)])
    assert s.up(5) and not s.up(10) and not s.up(20) and s.up(35) and not s.up(40)
    assert s.next_up(20) == 30 and s.next_up(35) is None


def test_the_share_of_time_up_follows_what_was_asked():
    rng = random.Random(1)
    for u in (0.27, 0.6, 0.9):
        spells = gp.uptime_schedule(rng, 0, 400 * D, u, 3.8)
        up = sum(b - a for a, b in spells) / (400 * D)
        assert abs(up - u) < 0.05


def test_a_first_release_is_seen_only_while_up_unless_it_is_caught_up_later():
    sched = gp.Schedule([(0, 1000), (5000, 9000)])
    rows = [row("up", 500, 100_000), row("down", 2000, 100_000), row("down-late", 2000, 5100)]
    now = {"name": "now", "picks_update": lambda r, rng, rates: False}
    seen = gp.looked_at(rows, now, sched, random.Random(0), {}, 0, 9000)
    assert [r[0] for r, _ in seen] == ["up"]
    caught = {**now, "catch_up_h": 24}
    seen = dict((r[0], at) for r, at in gp.looked_at(rows, caught, sched, random.Random(0), {}, 0, 9000))
    assert seen == {"up": 500, "down": 5000}      # "down-late" was public 100 s after the validator came back: too late to count


def test_an_update_is_taken_only_if_the_option_picks_it():
    sched = gp.Schedule([(0, 10_000)])
    rows = [row("u1", 100, 90_000, first=0), row("u2", 200, 90_000, first=0)]
    pick_u1 = {"name": "x", "picks_update": lambda r, rng, rates: r[0] == "u1"}
    assert [r[0] for r, _ in gp.looked_at(rows, pick_u1, sched, random.Random(0), {}, 0, 10_000)] == ["u1"]


def test_an_advisory_that_arrives_too_soon_or_too_late_does_not_count():
    sched = gp.Schedule([(0, 10 * D)])
    rows = [row("soon", 100, 100 + 60), row("late", 100, 100 + 8 * D), row("fine", 100, 100 + 2 * D)]
    option = {"name": "x", "picks_update": lambda r, rng, rates: False}
    assert [r[0] for r, _ in gp.looked_at(rows, option, sched, random.Random(0), {}, 0, 10 * D)] == ["fine"]


def test_a_name_one_edit_from_a_popular_package_is_a_squat_and_the_package_itself_is_not():
    squat = gp.Squat(["express", "lodash", "react-dom"])
    assert squat("expresss") and squat("lodahs") and squat("lodsh") and squat("reactdom") and squat("react_dom") and squat("lodesh")
    assert not squat("lodxxh") and not squat("exprxxs")
    assert not squat("express") and not squat("totally-unrelated")


def test_the_window_needs_enough_distinct_events_to_open():
    rows = [row(f"mal{chr(97 + i)}x", 10 * D + i * 3 * H, 10 * D + i * 3 * H + 3 * H, publisher=f"p{i}") for i in range(30)]
    option = {"name": "x", "picks_update": lambda r, rng, rates: False}
    days = gp.replay(rows, option, 0.999, 3.8, 10 * D, random.Random(0), 10, {})
    assert days is not None and 3 <= days <= 6


def test_a_rate_is_read_between_the_uptimes_that_were_simulated():
    from api.app import at_uptime
    cells = {"27%": 6.9, "60%": 12.6, "90%": 18.2, "100%": 20.0}
    assert at_uptime(cells, 0.27) == 6.9 and at_uptime(cells, 1.0) == 20.0
    assert abs(at_uptime(cells, 0.435) - 9.75) < 0.01 and at_uptime(cells, 0.0) == 0.0
    assert abs(at_uptime(cells, 0.25) - 6.9 * 0.25 / 0.27) < 0.01


def test_the_projection_the_page_shows_comes_from_the_measurement_file(tmp_path, monkeypatch):
    import json
    from api import app as api
    cell = lambda q, w: {"quiet": {"distinct_in_14_days": q}, "wave": {"distinct_per_day": w, "to_20": {"median_days": 8}}}
    doc = {"measured": "2026-12-16 22:28 UTC", "registry_malicious_answerable": {"quiet": {"from": "2026-12-03", "to": "2026-12-12"}, "wave": {"from": "2026-11-09", "to": "2026-12-02"}},
           "options": {"now": {"27%": cell(6.9, 1.5), "60%": cell(12.6, 3.0), "90%": cell(18.2, 4.3), "100%": cell(20.0, 4.7)}}}
    f = tmp_path / "gate-projection.json"
    f.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setattr(api, "GATE_PROJECTION", f)
    view = api.projection_view(20, 0.2453)
    assert view["opens"] is False and view["opens_if_never_stopping"] is True and view["per_window_never_stopping"] == 20.0
    assert 5 < view["per_window_at_uptime"] < 6.9 and view["since"] == "2026-12-03" and view["wave_days_at_90_percent_uptime"] == 8
    assert api.projection_view(20, 0.95)["opens"] is False and api.projection_view(21, None)["per_window_at_uptime"] is None
    monkeypatch.setattr(api, "GATE_PROJECTION", tmp_path / "missing.json")
    assert api.projection_view(20, 0.5) is None


def test_the_rows_and_dates_follow_the_way_releases_are_chosen_now(tmp_path, monkeypatch):
    import json
    from api import app as api
    cell = lambda q, w, d: {"quiet": {"distinct_in_14_days": q}, "wave": {"distinct_per_day": w, "to_20": {"median_days": d}}}
    doc = {"measured": "2026-12-16 22:28 UTC", "registry_malicious_answerable": {"quiet": {"from": "2026-12-03", "to": "2026-12-12"}, "wave": {"from": "2026-11-09", "to": "2026-12-02"}},
           "options": {"now": {"27%": cell(6.9, 1.5, None), "60%": cell(12.6, 3.0, None), "90%": cell(18.2, 4.3, 8), "100%": cell(20.0, 4.7, None)},
                       "a_plus_b": {"27%": cell(17.2, 3.0, 8), "60%": cell(22.0, 5.0, 7), "90%": cell(28.8, 6.0, 7), "100%": cell(30.2, 6.5, None)}}}
    f = tmp_path / "gate-projection.json"
    f.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setattr(api, "GATE_PROJECTION", f)
    assert api.policy_option({}) == "now" and api.policy_option({"selection": "young"}) == "b_new_package_unscoped"
    assert api.policy_option({"selection": "young", "catch_up_hours": 24}) == "a_plus_b" and api.policy_option({"catch_up_hours": 24}) == "a_catch_up"
    since = 1_797_500_000          # 17 December 2026
    view = api.projection_view(20, 0.245, {"selection": "young", "catch_up_hours": 24, "since_ns": since * 10**9})
    assert view["option"] == "a_plus_b" and view["opens"] is False and 15 < view["per_window_at_uptime"] < 17.2
    assert [r["uptime"] for r in view["rows"]] == [0.27, 0.6, 0.9, 1.0]
    assert [r["days_to_open"] for r in view["rows"]] == [None, round(14 * 20 / 22.0 + 2, 1), round(14 * 20 / 28.8 + 2, 1), round(14 * 20 / 30.2 + 2, 1)]
    assert view["earliest_open_never_stopping"] > "2026-12-22" and view["earliest_open_in_a_wave"] > "2026-12-22"
    assert view["before_checkpoint_2"] is False and view["checkpoint_2_ends"] == "2026-12-22"
