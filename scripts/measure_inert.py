"""What releases with nothing to run cost in false alarms, before and after they are recognised.

    python -m scripts.measure_inert --db <validator.sqlite> [--db ...] [--write]

The benign pool is every npm release our validators sampled from the feed that is not labelled
malicious, with the answer the reference miner gave on it at the time (registry detector v1).
That is "before". "After" keeps every answer but those for releases the static check calls
inert (feeds/inert.py), which the miner now answers with INERT_P; and, separately, drops them,
which is what a round now does. Candidates are downloaded and read, never run; one that the
registry no longer serves keeps its old answer and is counted as unavailable.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import statistics
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from feeds.download import UnsafeArchive, fetch, unpacked
from feeds.inert import is_inert, may_be_inert
from subnet.miner.honest import INERT_P
from subnet.protocol.models import Release
from subnet.scoring.rules import clip, loss

REPO = Path(__file__).resolve().parents[1]
REFERENCE = "wardmoth-static-lr/1038"
MIN_POSITIVES, BASELINE_PER_POSITIVE = 3, 0.2      # a baseline loses about 1/5 on each malicious release


def answered(dbs: list[Path]) -> list[tuple[Release, float]]:
    seen: dict[str, tuple[Release, float]] = {}
    for db in dbs:
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        for key, release, p in c.execute(
                "SELECT i.key, i.release, a.p FROM answers a JOIN challenges ch USING(challenge_id) "
                "JOIN items i ON i.key=ch.item_key WHERE i.source='feed' AND i.ecosystem='npm' AND ch.stage=0 "
                "AND a.abstain=0 AND a.p IS NOT NULL AND a.model=? AND (i.label IS NULL OR i.label=0)", (REFERENCE,)):
            seen[key] = (Release.model_validate_json(release), p)
    return list(seen.values())


def inspect(client: httpx.Client, release: Release) -> str:
    if not may_be_inert(release.metadata):
        return "runs"
    try:
        with unpacked(fetch(release.tarball_url, release.tarball_integrity, client=client)) as ex:
            return "inert" if is_inert(ex, release.metadata) else "runs"
    except (UnsafeArchive, httpx.HTTPError, OSError, ValueError):
        return "unavailable"


def cost(ps: list[float], per_round: float) -> dict | None:
    """``per_round``: releases in a round. Skill is at most 1 - per_round x mean loss / the baseline's loss."""
    if not ps:
        return None
    mean = statistics.fmean(loss(clip(p), 0) for p in ps)
    return {"releases": len(ps), "share_said_malicious": round(sum(p >= 0.5 for p in ps) / len(ps), 4),
            "mean_false_alarm_loss": round(mean, 6),
            "best_possible_skill_in_a_round": round(1 - per_round * mean / (MIN_POSITIVES * BASELINE_PER_POSITIVE), 2)}


def summarise(rows: list[tuple[str, str, float]], positive_share: float) -> dict:
    """``rows``: (version, verdict, old probability). ``positive_share``: of everything sampled."""
    inert = [r for r in rows if r[1] == "inert"]
    kept = [r[2] for r in rows if r[1] != "inert"]
    share = len(inert) / len(rows)
    per_round = MIN_POSITIVES / positive_share              # inert releases among them
    scored_per_round = per_round * (1 - share)              # rounds no longer hold them
    stage = [r for r in rows if r[0] == "0.0.0-stage"]
    return {
        "benign_releases": len(rows),
        "inert": len(inert), "inert_share": round(share, 3),
        "inert_that_are_versioned_0.0.0-stage": sum(r[0] == "0.0.0-stage" for r in inert),
        "versioned_0.0.0-stage": len(stage),
        "unavailable_to_check": sum(r[1] == "unavailable" for r in rows),
        "inert_before": cost([r[2] for r in inert], per_round),
        "releases_in_a_round": {"before": round(per_round), "after": round(scored_per_round)},
        "mean_loss_a_round_can_bear": {"before": float(f"{MIN_POSITIVES * BASELINE_PER_POSITIVE / per_round:.2g}"),
                                       "after": float(f"{MIN_POSITIVES * BASELINE_PER_POSITIVE / scored_per_round:.2g}")},
        "before": cost([r[2] for r in rows], per_round),
        "after_detector_rule": cost([INERT_P if r[1] == "inert" else r[2] for r in rows], per_round),
        "after_in_a_round": cost(kept, scored_per_round),
        # like for like: without the releases that have gone from the registry, which keep an old answer
        "checkable": {
            "before": cost([p for _, v, p in rows if v != "unavailable"], per_round),
            "after_detector_rule": cost([INERT_P if v == "inert" else p for _, v, p in rows if v != "unavailable"], per_round),
            "after_in_a_round": cost([p for _, v, p in rows if v == "runs"], scored_per_round),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", type=Path, action="append", required=True, help="validator database(s) to read")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    rates = json.loads((REPO / "docs" / "attack-run" / "real-positive-rate.json").read_text(encoding="utf-8"))
    rows = answered(a.db)
    client = httpx.Client(timeout=30, follow_redirects=False)
    with ThreadPoolExecutor(6) as threads:
        verdicts = list(threads.map(lambda r: inspect(client, r[0]), rows))
    out = summarise([(r.version, v, p) for (r, p), v in zip(rows, verdicts)],
                    rates["share_of_sampled_releases_expected_malicious"])
    if a.write:
        (REPO / "docs" / "attack-run" / "false-alarms.json").write_text(json.dumps(out, indent=1), newline="\n")
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
