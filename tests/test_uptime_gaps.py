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
