"""Wait for the first closed round on the local chain and say what happened, with times from the start.

    docker compose -f docker-compose.chain.yml exec stack python docker/first_round.py

Reads the API of the stack, the validator log and the chain state the entrypoint wrote. Exits 0 once a round
has closed and the validator has set weights that give a miner something; 1 on time out.
"""
from __future__ import annotations

import argparse
import ast
import json
import sqlite3
import sys
import time
from datetime import datetime, timezone
import urllib.request
from pathlib import Path


def get(url: str):
    return json.load(urllib.request.urlopen(url, timeout=20))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--data", default="/data")
    ap.add_argument("--timeout", type=float, default=600)
    a = ap.parse_args()
    data = Path(a.data)
    started = float((data / "started-at").read_text())
    state = json.loads((data / "localnet-state.json").read_text())
    owner = next(n["uid"] for n in state["neurons"] if n["role"] != "external" and "owner" in n["role"])
    role_of = {n["uid"]: n["role"] for n in state["neurons"]}
    t0, first, weights = time.time(), None, None
    while time.time() - t0 < a.timeout:
        try:
            rounds = get(a.api + "/v1/rounds")["rounds"]
        except Exception:
            rounds = []
        if rounds and first is None:
            first = min(rounds, key=lambda r: r["closed_ns"])
        log = data / "logs" / "validator.log"
        lines = [l for l in log.read_text(errors="replace").splitlines() if "weights set:" in l] if log.exists() else []
        for line in lines:
            got = ast.literal_eval(line.split("weights set:", 1)[1].strip())
            if first and any(v > 0 for u, v in got.items() if u != owner):
                at = datetime.strptime(" ".join(line.split()[:2]).split(",")[0], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                weights = (at.timestamp(), got)
                break
        if first and weights:
            break
        time.sleep(3)
    if not first:
        print(f"no round has closed after {a.timeout:.0f} s", file=sys.stderr)
        return 1
    ready = (data / "localnet-state.json").stat().st_mtime - started
    try:
        db = sqlite3.connect(f"file:{data / 'validator' / 'ledger.sqlite'}?mode=ro", uri=True)
        asked = db.execute("SELECT MIN(ts_ns) FROM ledger WHERE kind='challenge'").fetchone()[0] / 1e9 - started
    except Exception:
        asked = float("nan")
    print(f"seconds since the container started: subnet registered {ready:.0f}, first challenge {asked:.0f}, "
          f"first round closed {first['closed_ns'] / 1e9 - started:.0f}" + (f", weights set {weights[0] - started:.0f}" if weights else ""))
    print(f"first round: round {first['round_id']}, {first['n_items']} challenges, {first['n_positives']} of them malicious, pool {first['pool']}")
    for m in sorted(first["miners"], key=lambda m: -(m["provisional_skill"] or 0)):
        print(f"  uid {m['uid']} {role_of.get(m['uid'], '?'):<12} skill {m['provisional_skill']}")
    if not weights:
        print(f"the validator had set no weights for a miner after {a.timeout:.0f} s", file=sys.stderr)
        return 1
    print("weights set on the chain: " + ", ".join(f"uid {u} {role_of.get(u, '?')} {w:.3f}" for u, w in sorted(weights[1].items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
