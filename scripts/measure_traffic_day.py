"""What the validator itself counted on the wire, by source, over a window of whole hours.

    python scripts/measure_traffic_day.py [--data-dir ~/.wardmoth/testnet/validator] [--since 2026-12-17T09:00:00Z]
                                          [--until ...] [--write docs/data-use/traffic-day.json]

Reads ``traffic.jsonl`` (one record per hour the validator was running: bytes received and sent per source, and
counts such as documents fetched) and the current hour from ``traffic_state.json``. The totals are the validator's
own counters, not estimates. The validator is not always up, so the output also gives how long it was up in the
window (from the gaps the API's ``/v1/uptime`` reports) and the totals per hour of uptime, so a day at full
uptime is 24 of those. An hour with a start or a stop inside it is counted for the part that was up.
"""
from __future__ import annotations

import argparse
import json
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

MB = 1e6


def parse(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def load(data_dir: Path, since: datetime | None, until: datetime | None, include_current: bool = True) -> list[dict]:
    rows = []
    path = data_dir / "traffic.jsonl"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    state_path = data_dir / "traffic_state.json"
    if include_current and state_path.exists():
        st = json.loads(state_path.read_text(encoding="utf-8"))
        at = st.get("line_hour")                                   # the hour being counted now, not yet written
        if at and st.get("line"):
            rows.append({"at": at + ":00:00Z", "current": True,
                         "sources": {k: {"rx": v[0], "tx": v[1], "requests": v[2]} for k, v in st["line"].items()},
                         "counts": st.get("events_line", {})})
    out = []
    for r in rows:
        t = parse(r["at"])
        if (since and t < since) or (until and t >= until):
            continue
        out.append(r)
    return out


def up_seconds(start: datetime, end: datetime, gaps: list[dict]) -> float:
    """Seconds in [start, end) that no gap covers (gaps are the intervals the validator was not running)."""
    a, b = start.timestamp() * 1000, end.timestamp() * 1000
    down = sum(max(0.0, min(b, g["to_ms"]) - max(a, g["from_ms"])) for g in gaps)
    return max(0.0, (b - a - down) / 1000)


def summarise(rows: list[dict], up_s: float | None = None) -> dict:
    sources: dict[str, dict] = {}
    counts: dict[str, int] = {}
    for r in rows:
        for k, v in r["sources"].items():
            s = sources.setdefault(k, {"rx": 0, "tx": 0, "requests": 0})
            for f in s:
                s[f] += v.get(f, 0)
        for k, v in (r.get("counts") or {}).items():
            counts[k] = counts.get(k, 0) + v
    n = len(rows)
    total = sum(v["rx"] + v["tx"] for v in sources.values())
    per_up_hour = (lambda mb: round(mb / (up_s / 3600), 2)) if up_s else (lambda mb: None)
    per_day = (lambda mb: round(mb / (up_s / 3600) * 24, 1)) if up_s else (lambda mb: None)
    # the number that is held to the daily budget: everything received over the interface by the validator
    return {"records": n, "hours": [r["at"] for r in rows],
            "total_mb": round(total / MB, 1),
            "hours_up": round(up_s / 3600, 2) if up_s else None,
            "mb_per_hour_up": per_up_hour(total / MB),
            "mb_per_day_of_24_hours_up": per_day(total / MB),
            "mb_per_day_by_source": {k: per_day((v["rx"] + v["tx"]) / MB) for k, v in sorted(sources.items(), key=lambda kv: -(kv[1]["rx"] + kv[1]["tx"]))},
            "sources_mb": {k: round((v["rx"] + v["tx"]) / MB, 1) for k, v in sorted(sources.items(), key=lambda kv: -(kv[1]["rx"] + kv[1]["tx"]))},
            "requests": sum(v["requests"] for v in sources.values()),
            "counts": dict(sorted(counts.items()))}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path.home() / ".wardmoth" / "testnet" / "validator")
    ap.add_argument("--since", help="first hour to include, e.g. 2026-12-17T09:00:00Z")
    ap.add_argument("--until", help="first hour to leave out")
    ap.add_argument("--api", default="http://127.0.0.1:8001", help="where /v1/uptime says when the validator was down")
    ap.add_argument("--write", type=Path)
    a = ap.parse_args()
    since = parse(a.since) if a.since else None
    until = parse(a.until) if a.until else None
    rows = load(a.data_dir, since, until)
    up_s = None
    if rows:
        start = parse(rows[0]["at"])
        end = datetime.now(timezone.utc)
        if until and until < end:                      # the time up is counted over the same hours as the bytes
            end = until
        try:
            with urllib.request.urlopen(a.api.rstrip("/") + "/v1/uptime", timeout=20) as r:
                body = json.loads(r.read())
            up_s = up_seconds(start, end, (body.get("data") or body)["gaps"])
        except Exception as exc:                       # without the API the per-hour figures are left out
            print("no uptime from the API:", exc)
    out = summarise(rows, up_s)
    out["window"] = {"since": a.since, "until": a.until, "measured_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    print(json.dumps({k: v for k, v in out.items() if k != "hours"}, indent=1))
    if a.write:
        a.write.parent.mkdir(parents=True, exist_ok=True)
        a.write.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
