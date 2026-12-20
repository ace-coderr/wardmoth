"""The uptime log says why the testnet and the publisher were not running."""
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from api import app as api
from scripts.uptime_gaps import launch_note, parse

T = lambda text: parse(text)
ROOT = Path(__file__).resolve().parents[1]


def test_a_restart_that_nothing_answered_for_an_hour_is_logged_with_how_it_was_started():
    note = launch_note(T("2026-12-17T16:12:45Z"), T("2026-12-17T19:45:08Z"), [T("2026-12-17T18:30:10Z")], "manual")
    assert note["kind"] == "launcher" and note["at"] == "2026-12-17T18:30:10Z" and note["until"] == "2026-12-17T19:45:08Z"
    assert "restarted and nothing started the testnet and the publisher for 75 min" in note["cause"]
    assert note["cause"].endswith("started by hand.")


def test_a_restart_that_came_back_by_itself_is_not_a_gap_to_explain():
    assert launch_note(T("2026-12-17T18:25:00Z"), T("2026-12-17T18:31:30Z"), [T("2026-12-17T18:30:10Z")], "logon") is None
    assert launch_note(T("2026-12-17T18:25:00Z"), T("2026-12-17T18:26:00Z"), [], "task") is None       # a short pause
    assert launch_note(None, T("2026-12-17T18:26:00Z"), [], "task") is None                            # the first ever start


def test_a_loop_that_stopped_without_a_restart_says_so():
    note = launch_note(T("2026-12-17T10:00:00Z"), T("2026-12-17T10:20:00Z"), [T("2026-12-16T08:00:00Z")], "task")
    assert "not running for 20 min with no restart in between" in note["cause"] and note["cause"].endswith("by the scheduled check.")


def test_the_note_is_read_by_the_api_and_the_wait_is_a_part_of_the_gap():
    ns = lambda text: int(T(text).timestamp() * 1e9)
    note = launch_note(T("2026-12-17T16:12:45Z"), T("2026-12-17T19:45:08Z"), [T("2026-12-17T18:30:10Z")], "manual")
    notes = [{"at": ns("2026-12-17T16:25:29Z"), "until": None, "kind": "sleep", "cause": "slept"},
             {"at": ns("2026-12-17T18:28:07Z"), "until": None, "kind": "wake", "cause": "woke"},
             {"at": ns(note["at"]), "until": ns(note["until"]), "kind": "launcher", "cause": note["cause"]}]
    a, b = ns("2026-12-17T16:13:00Z"), ns("2026-12-17T19:45:00Z")
    parts = {p["kind"]: p["seconds"] for p in api.gap_parts(a, b, notes, [], 600 * 10**9)}
    assert parts["laptop asleep"] == 7_358 and parts["not started after a restart"] == 4_490       # 18:30:10 to 19:45:00, awake
    assert sum(parts.values()) <= (b - a) // 10**9
    chain = [(ns("2026-12-17T18:29:07Z"), ns("2026-12-17T19:45:18Z"))]     # the validator's note spans the wait: nothing was running to ask
    both = {p["kind"]: p["seconds"] for p in api.gap_parts(a, b, notes, chain, 600 * 10**9)}
    assert both["chain unreachable"] == 63 and both["not started after a restart"] == 4490      # 63 s are before the boot that began the wait


def test_the_command_line_prints_the_note_or_nothing():
    run = lambda args: subprocess.run([sys.executable, "-m", "scripts.uptime_gaps"], input=json.dumps(args), capture_output=True,
                                      text=True, cwd=ROOT, timeout=30).stdout
    out = run({"previous_beat": "2026-12-17T16:12:45Z", "now": "2026-12-17T19:45:08Z", "boots": ["2026-12-17T18:30:10Z"], "trigger": "logon"})
    assert json.loads(out)["kind"] == "launcher" and "by the logon task" in out
    assert run({"previous_beat": None, "now": "2026-12-17T19:45:08Z"}) == ""


def test_every_powershell_script_parses():
    import shutil
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if not powershell:
        import pytest
        pytest.skip("no PowerShell here")
    for script in sorted((ROOT / "scripts").glob("*.ps1")):
        check = ("$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$null,[ref]$e); "
                 "if ($e) { $e | ForEach-Object { $_.Message }; exit 1 }" % str(script).replace("'", "''"))
        r = subprocess.run([powershell, "-NoProfile", "-Command", check], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f"{script.name}: {r.stdout}"


def test_each_of_the_last_seven_days_gets_its_own_up_share():
    DAY = 86_400 * 10**9
    S = 10**9
    t = lambda text: int(T(text).timestamp() * 1e9)
    first, now = t("2026-12-13T09:13:00Z"), t("2026-12-18T11:40:00Z")
    last = now - 30 * S
    gaps = [(t("2026-12-17T23:02:49Z"), t("2026-12-18T02:03:01Z"), [{"kind": "laptop asleep", "seconds": 10805}]),
            (t("2026-12-18T02:03:04Z"), t("2026-12-18T11:36:56Z"), [{"kind": "laptop asleep", "seconds": 34431}])]
    out = api.daily_uptime(first, last, now, gaps)
    assert [d["day"] for d in out] == ["2026-12-13", "2026-12-14", "2026-12-15", "2026-12-16", "2026-12-17", "2026-12-18"]   # the ledger began on the 13th
    by = {d["day"]: d for d in out}
    assert by["2026-12-13"]["partial"] and by["2026-12-16"]["up_fraction"] == 1.0 and by["2026-12-16"]["down_seconds"] == 0
    evening = by["2026-12-17"]                      # the sleep began at 23:02:49 and went on past midnight
    assert evening["down_seconds"] == 3431 and evening["parts"] == [{"kind": "laptop asleep", "seconds": round(10805 * 3431 / 10812)}]
    today = by["2026-12-18"]                        # 7381 s of the sleep after midnight, then the hibernation to 11:36:56
    assert today["partial"] and today["down_seconds"] == 7381 + 34432
    assert today["up_fraction"] == round(1 - (7381 + 34432) / (11 * 3600 + 40 * 60), 4)
    assert abs(sum(d["down_seconds"] for d in out) - sum((b - a) // S for a, b, _ in gaps)) <= 2     # nothing lost or counted twice
    assert api.daily_uptime(None, None, now, []) == []
    silent = api.daily_uptime(first, now - 600 * S, now, [])                                          # silent for 10 minutes and still is
    assert silent[-1]["down_seconds"] == 600


def test_seven_days_at_most():
    S = 10**9
    t0 = int(T("2026-11-01T00:00:00Z").timestamp() * 1e9)
    out = api.daily_uptime(t0, t0 + 30 * 86_400 * S, t0 + 30 * 86_400 * S + 5 * S, [])
    assert len(out) == 7 and all(d["up_fraction"] == 1.0 for d in out)


def test_subtracting_one_span_from_another():
    assert api.subtract([(0, 10)], [(3, 5)]) == [(0, 3), (5, 10)]
    assert api.subtract([(0, 10)], [(0, 10)]) == [] and api.subtract([(0, 10)], [(20, 30)]) == [(0, 10)]
    assert api.subtract([(0, 10), (12, 20)], [(8, 14)]) == [(0, 8), (14, 20)]


def _note(at, kind, cause, until=None):
    return {"at": at * 10**9, "until": until * 10**9 if until else None, "kind": kind, "cause": cause}


def test_a_chain_outage_does_not_count_the_time_the_laptop_was_asleep():
    notes = [_note(1600, "sleep", "asleep"), _note(9000, "wake", "woke")]
    seconds = [(x // 10**9, y // 10**9) for x, y in
               api.awake_outages([(1000 * 10**9, 10000 * 10**9)], [(1500 * 10**9, 9100 * 10**9)], notes, 120 * 10**9)]
    assert seconds == [(1000, 1600), (9000, 10000)]


def test_a_gap_cause_reads_in_order_and_leaves_out_what_did_not_happen_in_it():
    notes = [_note(100, "chain", "Chain out of reach.", until=20000),
             _note(990, "wake", "The laptop woke (Windows wake source: Power Button)."),
             _note(1010, "sleep", "The laptop went to sleep: see the reason (Windows sleep reason: Battery)."),
             _note(5000, "wake", "The laptop woke (Windows wake source: S4 Doze to Hibernate)."),
             _note(5003, "sleep", "The laptop went to sleep: it moved from sleep to hibernation (Windows sleep reason: Hibernate from Sleep - Fixed Timeout)."),
             _note(8000, "wake", "The laptop woke (Windows wake source: Unknown).")]
    cause = api.gap_cause(1000 * 10**9, 8100 * 10**9, notes, [{"kind": "laptop asleep", "seconds": 7000}], 120 * 10**9)
    assert cause.startswith("The laptop went to sleep: the battery ran low")
    assert "Chain out of reach" not in cause and "Power Button" not in cause and "S4 Doze" not in cause
    assert cause.index("hibernation") < cause.index("Unknown")
    with_chain = api.gap_cause(1000 * 10**9, 8100 * 10**9, notes, [{"kind": "chain unreachable", "seconds": 60}], 120 * 10**9)
    assert with_chain.startswith("Chain out of reach.")
