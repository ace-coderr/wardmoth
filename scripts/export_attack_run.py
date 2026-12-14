"""Export the attack experiment's measured results for the Attack Lab and docs/ATTACKS.md.

Reads only the running API and the validator's own log; nothing is edited by hand.

    python scripts/export_attack_run.py [--api http://127.0.0.1:8000] [--exp ~/.wardmoth/experiment]
    python scripts/export_attack_run.py --api http://127.0.0.1:8001 --exp ~/.wardmoth/testnet     # testnet run

Writes  web/data/attack-run.json            summary read by the Attack Lab
        docs/attack-run/miners.json         per-miner state and chain incentive
        docs/attack-run/rounds.json         every closed round in full
        docs/attack-run/validator.log.gz    the validator log, with home-directory paths removed
"""
from __future__ import annotations

import argparse
import gzip
import json
import re
import time
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parents[1]
HONEST = ("wardmoth-static", "wardmoth-capability")      # the reference detector, v1 and v2
HOME_PATH = re.compile(r"(?:/mnt/[a-z]/Users/|/home/|[A-Za-z]:\\Users\\)[^/\\\n\"']+")


def redact(line: str) -> str:
    """Tracebacks name files under somebody's home directory; the published log must not."""
    return HOME_PATH.sub("~", line)


def strategy_of(model: str | None) -> str:
    if not model:
        return "unknown"
    return "honest (static analysis + model)" if model.startswith(HONEST) else model.split(":", 1)[0].replace("attack-", "")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--exp", default=str(Path.home() / ".wardmoth" / "experiment"))
    a = ap.parse_args()
    c = httpx.Client(timeout=60)
    miners = c.get(f"{a.api}/v1/miners").json()
    rounds_list = c.get(f"{a.api}/v1/rounds", params={"limit": 200}).json()["rounds"]
    rounds = [c.get(f"{a.api}/v1/rounds/{r['round_id']}").json() for r in rounds_list]
    net = c.get(f"{a.api}/v1/network").json()
    if not rounds:
        raise SystemExit("no closed round yet; nothing to export")

    # incentive is already each miner's share of all miner emission; what the owner UID gets is burned
    live = [m for m in miners["miners"] if m.get("axon") and m["uid"] != miners["owner_uid"]]
    burned = 1 - sum(m["incentive"] for m in miners["miners"] if m["uid"] != miners["owner_uid"])
    rows = []
    for m in sorted(live, key=lambda m: -m["incentive"]):
        r = m.get("latest_round") or {}
        rows.append({"uid": m["uid"], "hotkey": m["hotkey"], "strategy": strategy_of(m.get("model")), "rounds": m["rounds"],
                     "skill": r.get("skill"), "detector": m.get("latest_round_detector"), "real": m.get("real"), "synthetic": m.get("synthetic"), "latest_settled": m.get("latest_settled"), "weight": m["weight"], "incentive": m["incentive"],
                     "emission_share": m["incentive"], "eligible": m["eligible"],
                     "answers": m["answers"], "failures": m["failures"]})
    honest = [r for r in rows if r["strategy"].startswith("honest")]
    cheaters = [r for r in rows if not r["strategy"].startswith("honest")]
    of_round = {r["round_id"]: r["pool"] or "real" for r in rounds_list}
    real = sum(1 for p in of_round.values() if p == "real")
    what = f"{real} real-world and {len(of_round) - real} synthetic round(s)"
    if not any(m["incentive"] > 0 for m in live):
        above = [r["strategy"] for r in rows if r["weight"] > 0]
        verdict = (f"After {what}, no miner is being paid. "
                   + (f"Given weight by the rule: {', '.join(above)}; the chain has not paid it yet." if above else
                      "No miner, honest or cheating, has earned weight, so it all goes to the owner and is burned."))
    elif honest and cheaters:
        best = max(cheaters, key=lambda r: r["emission_share"])
        h = max(honest, key=lambda r: r["emission_share"])
        verdict = (f"After {what}, the chain paid the honest miner {h['emission_share']:.1%} of miner emission and the "
                   f"best-paid other strategy ({best['strategy']}) {best['emission_share']:.1%}; {burned:.1%} was burned."
                   + ("" if h["emission_share"] > best["emission_share"] else " The honest miner did NOT come out ahead."))
    else:
        verdict = f"{len(rounds)} scored round(s); no honest/cheater comparison available."
    cfg = net.get("config") or {}
    def total(pool: str, field: str) -> int:
        return sum(r[field] for r in rounds_list if (r["pool"] or "real") == pool)

    settled = sum(1 for r in rounds_list if r["status"] == "final")
    note = (f"netuid {(net.get('network') or {}).get('netuid')}: synthetic rounds hold {total('synthetic', 'n_items')} challenges, "
            f"{total('synthetic', 'n_positives')} of them malicious by construction; real-world rounds hold "
            f"{total('real', 'n_items')} challenges, {total('real', 'n_positives')} malicious releases "
            f"({settled} settled at day 7), provisional at {cfg.get('maturity_s', 0) / 3600:g} h, npm only; "
            f"exported {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}")
    out = {"note": note, "verdict": verdict, "miners": rows}
    (REPO / "web" / "data").mkdir(exist_ok=True)
    (REPO / "web" / "data" / "attack-run.json").write_text(json.dumps(out, indent=1))
    d = REPO / "docs" / "attack-run"
    d.mkdir(exist_ok=True)
    (d / "miners.json").write_text(json.dumps(miners, indent=1))
    (d / "rounds.json").write_text(json.dumps(rounds, indent=1))
    log = Path(a.exp) / "logs" / "validator.log"
    if log.exists():
        with log.open(encoding="utf-8", errors="replace") as src, gzip.open(d / "validator.log.gz", "wt", encoding="utf-8") as dst:
            for line in src:
                dst.write(redact(line))
    print(verdict)
    for r in rows:
        print(f"  uid {r['uid']:>2} {r['strategy']:34} rounds {r['rounds']} weight {r['weight']:.3f} share {r['emission_share']:.1%}")


if __name__ == "__main__":
    main()
