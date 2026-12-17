"""Say, for the uptime log, why the publisher loop and the testnet were not running for a while.

autostart.ps1 writes a beat every 30 seconds while its loop runs. When a loop starts and the last beat
is older than the gap threshold, this says what the gap was: a restart of the laptop that nothing
answered for a while, or a loop that had stopped on its own. The note goes into ``power.jsonl``
beside the validator's database, and the API shows it with the gap it belongs to.

    echo '{"previous_beat": "...Z", "now": "...Z", "boots": ["...Z"], "trigger": "logon"}' | python -m scripts.uptime_gaps

Prints one JSON line, or nothing when there was no gap worth a note.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone

GAP_S = 120                          # the same threshold as the ledger gaps in the API

STARTED = {"logon": "by the logon task", "task": "by the scheduled check", "manual": "by hand"}


def parse(text: str | None) -> datetime | None:
    if not text:
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


def stamp(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def minutes(seconds: float) -> str:
    m = round(seconds / 60)
    return f"{m} min" if m < 120 else f"{m // 60} h {m % 60:02d} min"


def launch_note(previous_beat: datetime | None, now: datetime, boots: list[datetime], trigger: str) -> dict | None:
    """A note for the uptime log, or None when the loop was not away long enough or has no earlier beat."""
    if previous_beat is None or (now - previous_beat).total_seconds() < GAP_S:
        return None
    how = STARTED.get(trigger, "by hand")
    since_boot = [b for b in boots if previous_beat <= b <= now]
    if since_boot:
        boot = max(since_boot)
        late = (now - boot).total_seconds()
        if late < GAP_S:
            return None                                  # it came back by itself within two minutes
        return {"at": stamp(boot), "until": stamp(now), "kind": "launcher",
                "cause": f"The laptop restarted and nothing started the testnet and the publisher for {minutes(late)}; "
                         f"they were started {how}."}
    gone = (now - previous_beat).total_seconds()
    return {"at": stamp(previous_beat), "until": stamp(now), "kind": "launcher",
            "cause": f"The publisher loop was not running for {minutes(gone)} with no restart in between; it was started again {how}."}


def main() -> int:
    args = json.load(sys.stdin)
    note = launch_note(parse(args.get("previous_beat")), parse(args["now"]),
                       [b for b in map(parse, args.get("boots", [])) if b], args.get("trigger", "manual"))
    if note:
        print(json.dumps(note))
    return 0


if __name__ == "__main__":
    sys.exit(main())
