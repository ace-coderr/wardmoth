"""How often can a real-world round close? Measured from the registry and the advisory feed.

    python -m scripts.measure_real_rate [--db <validator.sqlite> ...] [--write]

Two measurements, both from public metadata only (no package is downloaded):

1. **Advisory side.** Every OSV ``MAL-`` npm record touched in the last 37 days, each affected
   release looked up in the registry for its publish time. Releases published in a 30-day window
   that have since had a full 7 days count if an advisory or takedown arrived within those 7 days,
   and not before a miner could have answered. From these, the rate of positives the validator's
   sampling would catch and how often a round would close.
2. **Our own validators' releases.** The same check over every release they challenged.

A round needs 3 malicious releases. The simulation assumes the validator never stops.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import random
import sqlite3
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from feeds.registry import NPM_REGISTRY, UA, npm_path
from groundtruth.osv import OSV_BUCKET, parse_advisory, parse_ts
from groundtruth.labeler import SECURITY_HOLDING
from subnet.scoring.families import family
from subnet.scoring.gate import one_per_cluster
from subnet.scoring.rules import clip, loss

REPO = Path(__file__).resolve().parents[1]
DAY = 86400.0
WINDOW_DAYS, MATURE_DAYS = 30, 7
UPDATE_SAMPLE = 0.05            # the validator samples every first release and this share of updates
PROVISIONAL_H = 12
ANSWERABLE_S = 120              # an advisory sooner than this leaves no time to answer before it
MIN_POSITIVES, FAMILY_CAP = 3, 5


def get(client: httpx.Client, url: str):
    """JSON of ``url``, None if it does not exist; waits out rate limits."""
    for attempt in range(6):
        try:
            r = client.get(url, headers=UA)
        except httpx.HTTPError:
            time.sleep(2 ** attempt)
            continue
        if r.status_code == 404:
            return None
        if r.status_code == 200:
            return r.json()
        time.sleep(2 ** attempt)
    raise RuntimeError(f"gave up on {url}")


def recent_advisories(client: httpx.Client, since: float) -> list:
    r = client.get(f"{OSV_BUCKET}/npm/modified_id.csv", headers=UA)
    r.raise_for_status()
    ids = [ident.split("/")[-1] for mod, ident in (row[:2] for row in csv.reader(io.StringIO(r.text)) if len(row) > 1)
           if ident.split("/")[-1].startswith("MAL-") and parse_ts(mod).timestamp() >= since]
    with ThreadPoolExecutor(8) as threads:
        docs = threads.map(lambda i: get(client, f"{OSV_BUCKET}/npm/{i}.json"), ids)
        return [a for d in docs if d for a in parse_advisory(d) if a.ecosystem == "npm" and not a.withdrawn]


def times_of(client: httpx.Client, names: list[str], publishers: dict | None = None) -> dict[str, dict]:
    """name -> {version: publish time, "created": ...} as the registry still has it. ``publishers``,
    if given, collects (name, version) -> who published it, where the registry still says."""
    def one(name):
        doc = get(client, f"{NPM_REGISTRY}/{npm_path(name)}")
        out = {}
        if publishers is not None:
            for version, m in ((doc or {}).get("versions") or {}).items():
                who = (m.get("_npmUser") or {}).get("name")
                if who:
                    publishers[name, version] = who
        for version, at in ((doc or {}).get("time") or {}).items():
            if isinstance(at, str):
                out[version] = parse_ts(at).timestamp()
        return name, out
    with ThreadPoolExecutor(6) as threads:
        return dict(threads.map(one, names))


def releases_of(advisories: list, times: dict) -> tuple[list[dict], int]:
    """One row per advisory-covered release with a known publish time; also how many names had none."""
    by_release: dict[tuple, dict] = {}
    unknown = set()
    for a in advisories:
        t = times.get(a.name) or {}
        takedown = t.get(SECURITY_HOLDING)
        versions = a.versions or [v for v in t if v not in ("created", "modified", SECURITY_HOLDING)]
        known = [(v, t[v]) for v in versions if v in t and v != SECURITY_HOLDING]
        if not known and a.versions is None and "created" in t:
            known = [("*", t["created"])]
        if not known:
            unknown.add(a.name)
            continue
        first = min(x for x in (t.get("created"), *(at for _, at in known)) if x is not None)
        for v, at in known:
            public = a.published_ns / 1e9
            if takedown is not None and takedown >= at:
                public = min(public, takedown)
            row = by_release.setdefault((a.name, v), {"name": a.name, "version": v, "published": at,
                                                      "public": public, "first": at - first < 60})
            row["public"] = min(row["public"], public)
    return list(by_release.values()), len(unknown)


def simulate(positives: list[dict], start: float, days: float, rng: random.Random) -> list[float]:
    """Closing times of real-world rounds over ``days``, given which releases were sampled."""
    sampled = [p for p in positives if p["first"] or rng.random() < UPDATE_SAMPLE]
    # a release can join a round once 12 hours old and its label is public
    ready = sorted((max(p["published"] + PROVISIONAL_H * 3600, p["public"]), family("npm", p["name"])) for p in sampled)
    closed, waiting = [], {}
    for at, fam in ready:
        waiting[fam] = waiting.get(fam, 0) + 1
        if sum(min(FAMILY_CAP, n) for n in waiting.values()) >= MIN_POSITIVES:
            closed.append(at)
            waiting = {}
    return closed


def window_positives(positives: list[dict], publishers: dict, start: float, now: float, seeds: int = 20) -> dict:
    """What the gate would have counted: the distinct malicious releases known at a daily evaluation
    among those published in the last W days and at least 12 h old.

    Campaigns count once. The gate groups by publisher, scope and numbered name; the registry no
    longer names a publisher for most removed malware, so two bounds are given: grouping by what is
    still known (an upper bound), and also counting releases published within one hour as one campaign
    (a pessimistic one). ``new_validator`` is how long a validator that starts and never stops takes
    to hold K of them, under the pessimistic rule."""
    def distinct(rows: list, by_hour: bool) -> int:
        who = lambda p: publishers.get((p["name"], p["version"])) or (f"hour-{int(p['published'] // 3600)}" if by_hour else None)
        return len(one_per_cluster([(f"{p['name']}@{p['version']}", "npm", p["name"], who(p)) for p in rows]))

    def sample(seed: int, since: float = 0.0) -> list:
        rng = random.Random(seed)
        return [p for p in positives if (p["first"] or rng.random() < UPDATE_SAMPLE) and p["published"] >= since]

    def known(rows: list, since: float, t: float) -> list:
        return [p for p in rows if since <= p["published"] <= t - PROVISIONAL_H * 3600 and p["public"] <= t]

    samples = [sample(s) for s in range(seeds)]
    out: dict = {}
    for days in (7, 14):
        ts = []
        t = start + (days + 1) * DAY
        while t <= now:
            ts.append(t)
            t += DAY
        out[f"{days} days"] = {}
        for rule, by_hour in (("grouped_by_what_is_known", False), ("grouped_also_by_publish_hour", True)):
            series = {time.strftime("%Y-%m-%d", time.gmtime(t)): round(statistics.fmean(
                distinct(known(x, t - days * DAY - PROVISIONAL_H * 3600, t), by_hour) for x in samples)) for t in ts}
            v = list(series.values())
            out[f"{days} days"][rule] = {"evaluations": len(v), "lowest": min(v), "median": round(statistics.median(v)),
                                         "mean": round(statistics.fmean(v), 1), "highest": max(v), "daily": series}
    longest = 14
    starts = [start + off * DAY for off in range(int((now - start) / DAY) - longest + 1)]
    out["new_validator"] = {}
    for k in (10, 20, 30):
        took = []
        for s in starts:
            for seed in range(seeds // 2):
                rows = sample(seed, s)
                took.append(next((n for n in range(1, longest + 1)
                                  if distinct(known(rows, s, s + n * DAY), True) >= k), longest + 1))
        day = lambda q: quantile(took, q) if quantile(took, q) <= longest else None
        out["new_validator"][str(k)] = {"median_days": day(0.5), "9_in_10_days": day(0.9),
                                        "share_not_within_14_days": round(sum(n > longest for n in took) / len(took), 3)}
    return out


def quantile(values: list[float], q: float) -> float:
    values = sorted(values)
    return values[min(len(values) - 1, int(q * len(values)))]


def advisory_side(client: httpx.Client, now: float) -> tuple[dict, list]:
    start = now - (WINDOW_DAYS + MATURE_DAYS) * DAY
    end = now - MATURE_DAYS * DAY
    advisories = recent_advisories(client, start)
    publishers: dict = {}
    times = times_of(client, sorted({a.name for a in advisories}), publishers)
    releases, unknown = releases_of(advisories, times)
    inside = [r for r in releases if start <= r["published"] < end]
    positives = [r for r in inside if ANSWERABLE_S <= r["public"] - r["published"] <= MATURE_DAYS * DAY]
    delays = [(r["public"] - r["published"]) / 3600 for r in positives]
    expected = sum(1.0 if r["first"] else UPDATE_SAMPLE for r in positives)
    runs = [simulate(positives, start, WINDOW_DAYS, random.Random(s)) for s in range(200)]
    rounds = [len(x) for x in runs]
    gaps = [(b - a) / DAY for x in runs for a, b in zip([start, *x], x)]
    return {
        "window": {"days": WINDOW_DAYS, "from": time.strftime("%Y-%m-%d", time.gmtime(start)),
                   "to": time.strftime("%Y-%m-%d", time.gmtime(end))},
        "advisory_records_read": len(advisories),
        "names_with_no_publish_time_left": unknown,
        "releases_published_in_window_with_any_advisory": len(inside),
        "countable_positives": len(positives),
        "countable_positives_that_are_first_releases": sum(r["first"] for r in positives),
        "expected_sampled_positives": round(expected, 1),
        "expected_sampled_positives_per_day": round(expected / WINDOW_DAYS, 2),
        "hours_from_publish_to_public": {"median": round(statistics.median(delays), 1),
                                         "90th_percentile": round(quantile(delays, 0.9), 1)} if delays else None,
        "public_within_12h": round(sum(d <= 12 for d in delays) / len(delays), 3) if delays else None,
        "positives_in_a_gate_window": window_positives([r for r in releases if r["public"] - r["published"] >= ANSWERABLE_S
                                                        and r["public"] - r["published"] <= MATURE_DAYS * DAY],
                                                       publishers, start, now),
        "rounds_in_window": {"mean": round(statistics.fmean(rounds), 1), "min": min(rounds), "max": max(rounds)},
        "days_per_round_mean": round(WINDOW_DAYS / statistics.fmean(rounds), 2) if statistics.fmean(rounds) else None,
        "days_between_rounds": {"median": round(statistics.median(gaps), 2),
                                "90th_percentile": round(quantile(gaps, 0.9), 2),
                                "longest": round(max(gaps), 1)} if gaps else None,
    }, advisories


def our_releases(client: httpx.Client, dbs: list[Path], advisories: list, now: float) -> dict:
    """Every npm release our validators challenged, checked again against what is public now."""
    seen: dict[tuple, float] = {}
    for db in dbs:
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        for name, version, published in c.execute(
                "SELECT name, version, published_ns FROM items WHERE ecosystem='npm' AND source='feed'"):
            at = published / 1e9
            if now - at < (WINDOW_DAYS + MATURE_DAYS) * DAY:        # the advisories read cover these
                seen[name, version] = at
    by_name: dict[str, list] = {}
    for a in advisories:
        by_name.setdefault(a.name, []).append(a)
    times = times_of(client, sorted({n for n, _ in seen}))
    positives, too_soon = [], 0
    for (name, version), at in seen.items():
        public = [a.published_ns / 1e9 for a in by_name.get(name, []) if a.versions is None or version in a.versions]
        takedown = (times.get(name) or {}).get(SECURITY_HOLDING)
        if takedown is not None and takedown >= at:
            public.append(takedown)
        if not public:
            continue
        if version == SECURITY_HOLDING or min(public) - at < ANSWERABLE_S:
            too_soon += 1
        else:
            positives.append(min(public) - at)
    ages = [(now - at) / DAY for at in seen.values()]
    return {"releases_challenged": len(seen), "malicious_now_and_countable": len(positives),
            "malicious_but_public_before_anyone_could_answer": too_soon,
            "median_age_days": round(statistics.median(ages), 1) if ages else None,
            "hours_from_publish_to_public": sorted(round(x / 3600, 1) for x in positives)}


def false_alarms(dbs: list[Path], per_round: float) -> dict:
    """What the reference miner's answers on real releases cost, against what a round can bear.

    A round of N releases holding 3 malicious ones has a baseline loss of about 3 x 1/5. A miner's
    real-world skill is at most 1 - N x (its mean false-alarm loss) / that baseline, even if it
    catches every malicious release with certainty. So its mean loss per benign release must stay
    under about a fifth of the share of releases that are malicious."""
    rows = []
    for db in dbs:
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        rows += c.execute(
            "SELECT i.version, a.p FROM answers a JOIN challenges ch USING(challenge_id) JOIN items i ON i.key=ch.item_key "
            "WHERE i.source='feed' AND i.ecosystem='npm' AND ch.stage=0 AND a.abstain=0 AND a.p IS NOT NULL "
            "AND a.model LIKE 'wardmoth-static-lr/1038' AND (i.label IS NULL OR i.label=0)").fetchall()
    bearable = MIN_POSITIVES * 0.2 / per_round

    def cost(pick):
        if not pick:
            return None
        mean = statistics.fmean(loss(clip(p), 0) for _, p in pick)
        return {"answers": len(pick), "share_said_malicious": round(sum(p >= 0.5 for _, p in pick) / len(pick), 4),
                "mean_false_alarm_loss": round(mean, 6),
                "best_possible_skill_in_a_round": round(1 - per_round * mean / (MIN_POSITIVES * 0.2), 2)}

    return {"releases_in_a_round": round(per_round), "mean_loss_a_round_can_bear": float(f"{bearable:.2g}"),
            "all_releases": cost(rows),
            "placeholder_share": round(sum(v == "0.0.0-stage" for v, _ in rows) / len(rows), 3) if rows else None,
            "without_placeholders_versioned_0.0.0-stage": cost([r for r in rows if r[0] != "0.0.0-stage"])}


def sampled_per_day(dbs: list[Path]) -> float:
    """Releases a validator challenges in a full day, from the minutes in which it challenged any."""
    total, minutes = 0, 0
    for db in dbs:
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        ts = [r[0] for r in c.execute("SELECT ch.issued_ns FROM challenges ch JOIN items i ON i.key=ch.item_key "
                                      "WHERE i.source='feed' AND i.ecosystem='npm' AND ch.stage=0")]
        total, minutes = total + len(ts), minutes + len({t // 60_000_000_000 for t in ts})
    return total / minutes * 1440 if minutes else 0.0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", type=Path, action="append", default=[], help="validator database(s) to re-check")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    now = time.time()
    client = httpx.Client(timeout=60)
    side, advisories = advisory_side(client, now)
    out = {"measured": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now)),
           "what": "public registry and advisory metadata; no package downloaded", "advisory_side": side}
    if a.db:
        out["our_validators"] = our_releases(client, a.db, advisories, now)
        daily = sampled_per_day(a.db)
        positive_share = side["expected_sampled_positives_per_day"] / daily
        out["releases_sampled_per_day"] = round(daily)
        out["share_of_sampled_releases_expected_malicious"] = float(f"{positive_share:.2g}")
        if positive_share:
            out["reference_miner_on_real_releases"] = false_alarms(a.db, MIN_POSITIVES / positive_share)
    if a.write:
        (REPO / "docs" / "attack-run" / "real-positive-rate.json").write_text(json.dumps(out, indent=1), newline="\n")
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
