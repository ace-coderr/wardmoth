"""Write a static copy of the dashboard with the latest real data, for GitHub Pages.

    python scripts/export_snapshot.py --out <pages directory> [--api http://127.0.0.1:8001]

Reads only the running API. It writes nothing when the validator has not reported in the last
10 minutes, so a snapshot can never claim a time at which nothing was running. "Last live" is
the time the validator last read the chain, not the time of the export.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parents[1]
HOLD = REPO / ".git" / "hold-publishing"       # while this file exists, nothing is exported or pushed
FRESH_S = 600
FEED_ITEMS, LEDGER_ENTRIES, ROUNDS = 40, 200, 200
SITE = (".html", ".js", ".css", ".png", ".ico", ".svg", ".webmanifest", ".json", ".txt", ".woff2")


def copy_site(out: Path) -> None:
    for src in (REPO / "web").rglob("*"):
        rel = src.relative_to(REPO / "web")
        if src.is_file() and src.suffix in SITE and rel.parts[0] not in ("src", "__pycache__"):
            (out / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, out / rel)
    (out / "config.js").write_text("// Static copy: every page reads the files under data/snapshot, never a live API.\n"
                                   'window.WARDMOTH = { snapshot: "data/snapshot" };\n', newline="\n")
    (out / ".nojekyll").write_text("")


def export(api: str, out: Path, *, client: httpx.Client | None = None, now_ns: int | None = None) -> dict | None:
    c = client or httpx.Client(timeout=60)
    now_ns = now_ns or time.time_ns()

    def get(path: str, **params) -> str:
        r = c.get(api + path, params=params)
        r.raise_for_status()
        return r.text                    # kept as text: ledger timestamps do not fit a browser number

    network = get("/v1/network")
    net = json.loads(network)["network"] or {}
    uptime = get("/v1/uptime")
    # the last thing the validator did: a metagraph read, or a ledger entry while the chain is unreachable
    seen_ns = max(net.get("updated_ns", 0), json.loads(uptime).get("until_ms", 0) * 1_000_000)
    age = (now_ns - seen_ns) / 1e9
    if age > FRESH_S:
        print(f"not exporting: the validator last reported {age / 60:.0f} minutes ago")
        return None

    files = {"network.json": network, "miners.json": get("/v1/miners"), "replay.json": get("/v1/replay"),
             "uptime.json": uptime,
             "rounds.json": get("/v1/rounds", limit=ROUNDS)}
    for r in json.loads(files["rounds.json"])["rounds"]:
        files[f"rounds/{r['round_id']}.json"] = get(f"/v1/rounds/{r['round_id']}")
    files["feed.json"] = get("/v1/feed", limit=FEED_ITEMS)
    checks = {}
    for i in json.loads(files["feed.json"])["items"]:
        checks[i["key"]] = json.loads(get("/v1/check", ecosystem=i["ecosystem"], name=i["name"], version=i["version"]))
    files["check.json"] = json.dumps(checks, separators=(",", ":"))
    live = json.loads(get("/v1/ledger", start=0, limit=1))["live_head"] or {"seq": 0}
    start = max(0, live["seq"] - LEDGER_ENTRIES + 1)
    signed = (json.loads(get("/v1/ledger", start=0, limit=1))["signed_head"] or {}).get("seq", -1)
    if 0 <= signed < start:
        start = max(0, signed - 10)      # the window must contain the signed head to tie to it
    files["ledger.json"] = get("/v1/ledger", start=start, limit=min(1000, max(LEDGER_ENTRIES, live["seq"] - start + 1)))

    # the entry last committed on chain, with a few before it, so anyone can tie the snapshot to the chain
    anchored = [x for x in json.loads(files["ledger.json"]).get("anchors", []) if x.get("ok") and x["seq"] <= live["seq"]]
    if anchored:
        seq = max(anchored, key=lambda x: x["at_ns"])["seq"]
        files["anchor.json"] = get("/v1/ledger", start=max(0, seq - 9), limit=min(seq + 1, 10))

    meta = {"exported_ms": now_ns // 1_000_000, "last_live_ms": seen_ns // 1_000_000,
            "netuid": net.get("netuid"), "block": net.get("block"), "ledger_seq": live["seq"],
            "counts": json.loads(network)["counts"]}
    files["meta.json"] = json.dumps(meta, indent=1)

    copy_site(out)
    data = out / "data" / "snapshot"
    shutil.rmtree(data / "rounds", ignore_errors=True)
    for name, text in files.items():
        (data / name).parent.mkdir(parents=True, exist_ok=True)
        (data / name).write_text(text, encoding="utf-8", newline="\n")
    line = {**meta, "weights": {str(n["uid"]): [round(n["incentive"], 6), round(n["dividends"], 6)]
                                for n in net.get("neurons", [])}}
    with (data / "history.jsonl").open("a", encoding="utf-8", newline="\n") as h:
        h.write(json.dumps(line, separators=(",", ":")) + "\n")
    return meta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8001")
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    if HOLD.exists():
        print("publishing is on hold: remove", HOLD.name, "to resume")
        return 3
    meta = export(a.api.rstrip("/"), a.out)
    if not meta:
        return 3
    print(f"snapshot: block {meta['block']}, ledger entry {meta['ledger_seq']}, {meta['counts']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
