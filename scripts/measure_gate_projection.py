"""How soon could the real-world gate open, and what would change it? Measured, then simulated.

    python -m scripts.measure_gate_projection collect [--days 37] [--write]
    python -m scripts.measure_gate_projection analyse --db <validator.sqlite> [--api http://127.0.0.1:8001] [--write]

``collect`` rebuilds, from public metadata only (no package is downloaded), every npm release that has an
OSV ``MAL-`` advisory or a takedown, published in the last ``--days``: when it was published, when the answer
became public, whether it was the first release of its name, and what the registry still says about it. It
writes ``docs/attack-run/malicious-releases.json`` and says how many bytes it took.

``analyse`` turns that, the validator's own database and its uptime record into the numbers the gate depends on,
and replays the stream of malicious releases against a validator that is up only part of the time, for each way
of choosing which releases to challenge. Nothing in it changes how the validator scores.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sqlite3
import statistics
import sys
import time
import urllib.request
from bisect import bisect_right
from pathlib import Path

from concurrent.futures import ThreadPoolExecutor

import httpx

from feeds import selection
from feeds.registry import NPM_REGISTRY, UA, npm_path
from groundtruth.labeler import SECURITY_HOLDING
from groundtruth.osv import OSV_BUCKET, modified_rows, parse_advisory, to_ns
from subnet.scoring.gate import SHARED_PUBLISHERS, stem

REPO = Path(__file__).resolve().parents[1]
RELEASES = REPO / "docs" / "attack-run" / "malicious-releases.json"
RESULT = REPO / "docs" / "attack-run" / "gate-projection.json"
VALIDATION = REPO / "docs" / "attack-run" / "selection-validation.json"
POPULAR = REPO / "subnet" / "miner" / "data" / "popular_npm.txt"
DAY, HOUR = 86400.0, 3600.0
ANSWERABLE_S, MATURE_DAYS = 120, 7        # an advisory sooner than this leaves no time to answer; later than a week is never counted
PROVISIONAL_H, WINDOW_DAYS, K = 12, 14, 20
UPDATE_SAMPLE = 0.05
INSTALL_HOOKS = ("preinstall", "install", "postinstall")
COLUMNS = ["name", "version", "published", "public", "first", "prior_versions", "age_s", "publisher",
           "install_script", "dependencies", "repository", "provenance"]


# ---------------------------------------------------------------- collect

class Tally:
    """Bytes that came over the wire for each kind of request, as the HTTP layer saw them."""
    def __init__(self):
        self.bytes: dict[str, int] = {}
        self.requests: dict[str, int] = {}

    def hook(self, response: httpx.Response) -> None:
        response.read()
        kind = "osv" if "googleapis" in response.url.host else "npm_documents"
        self.bytes[kind] = self.bytes.get(kind, 0) + response.num_bytes_downloaded
        self.requests[kind] = self.requests.get(kind, 0) + 1


def get_json(client: httpx.Client, url: str):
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


def parse_time(s: str) -> float:
    from groundtruth.osv import parse_ts
    return parse_ts(s).timestamp()


def release_rows(advisories: list, docs: dict) -> list[list]:
    """One row per release that an advisory covers and whose publish time the registry still has."""
    out: dict[tuple, list] = {}
    for a in advisories:
        doc = docs.get(a.name) or {}
        times = {v: parse_time(t) for v, t in (doc.get("time") or {}).items() if isinstance(t, str)}
        created = times.get("created")
        takedown = times.get(SECURITY_HOLDING)
        versions = a.versions or [v for v in times if v not in ("created", "modified", SECURITY_HOLDING)]
        ordered = sorted(t for v, t in times.items() if v not in ("created", "modified", SECURITY_HOLDING))
        for v in versions:
            if v not in times or v == SECURITY_HOLDING:
                continue
            at = times[v]
            public = a.published_ns / 1e9
            if takedown is not None and takedown >= at:
                public = min(public, takedown)
            m = (doc.get("versions") or {}).get(v)
            row = out.get((a.name, v))
            if row:
                row[3] = min(row[3], public)
                continue
            first = min(x for x in (created, *ordered[:1]) if x is not None)
            out[a.name, v] = [a.name, v, at, public, int(at - first < 60), bisect_right(ordered, at - 1e-6),
                              round(at - created) if created is not None else None,
                              ((m or {}).get("_npmUser") or {}).get("name"),
                              None if m is None else int(any(k in (m.get("scripts") or {}) for k in INSTALL_HOOKS)),
                              None if m is None else len(m.get("dependencies") or {}),
                              None if m is None else int(bool(m.get("repository"))),
                              None if m is None else int(bool(((m.get("dist") or {}).get("attestations"))))]
    return list(out.values())


def collect(days: float, write: bool) -> dict:
    now = time.time()
    tally = Tally()
    client = httpx.Client(timeout=60, event_hooks={"response": [tally.hook]})
    rows, _ = modified_rows(client, "npm", to_ns_float(now - days * DAY), None)
    ids = sorted({i.split("/")[-1] for _, i in rows if i.split("/")[-1].startswith("MAL-")})
    with ThreadPoolExecutor(12) as pool:
        found = list(pool.map(lambda i: get_json(client, f"{OSV_BUCKET}/npm/{i}.json"), ids))
        advisories = [a for doc in found if doc for a in parse_advisory(doc) if a.ecosystem == "npm" and not a.withdrawn]
        names = sorted({a.name for a in advisories})
        docs = dict(zip(names, pool.map(lambda n: get_json(client, f"{NPM_REGISTRY}/{npm_path(n)}"), names)))
    releases = [r for r in release_rows(advisories, docs) if r[2] >= now - days * DAY]
    out = {"collected": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now)), "days": days,
           "what": "public registry and OSV metadata; no package downloaded",
           "advisories": len(advisories), "names": len(names), "names_without_publish_times": sum(1 for d in docs.values() if not d),
           "bytes_received": dict(tally.bytes), "requests": dict(tally.requests), "columns": COLUMNS,
           "releases": sorted(releases, key=lambda r: r[2])}
    if write:
        RELEASES.write_text(json.dumps(out, separators=(",", ":")), encoding="utf-8", newline="\n")
    return {k: v for k, v in out.items() if k != "releases"} | {"releases_listed": len(releases)}


def to_ns_float(t: float) -> int:
    return int(t * 1e9)


# ---------------------------------------------------------------- what the validator itself saw

def validator_side(db: Path, api: str) -> dict:
    """Releases challenged per hour of uptime, from the validator's database and its uptime record."""
    u = json.load(urllib.request.urlopen(f"{api}/v1/uptime"))
    since, until = u["since_ms"] / 1e3, u["until_ms"] / 1e3
    gaps = [(g["from_ms"] / 1e3, g["to_ms"] / 1e3) for g in u["gaps"]]

    def up(a: float, b: float) -> float:
        a, b = max(a, since), min(b, until)
        return max(0.0, b - a - sum(max(0.0, min(b, g1) - max(a, g0)) for g0, g1 in gaps))

    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    every = c.execute("SELECT first_publish, first_seen_ns/1e9, key, name, release, label, final_label, published_ns/1e9 FROM items "
                      "WHERE source='feed' AND ecosystem='npm'").fetchall()
    excluded = {k for k, in c.execute("SELECT key FROM excluded")}
    rows = [r for r in every if r[2] not in excluded]                 # a release with nothing to run is never put to the miners
    up_h = up(since, until) / HOUR
    first = [r for r in rows if r[0]]
    inert_new = list(excluded)
    gaps_n = len(gaps)
    out = {"from": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(since)), "to": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(until)),
           "hours_total": round((until - since) / HOUR, 1), "hours_up": round(up_h, 1), "up_fraction": u["up_fraction"], "gaps": gaps_n,
           "mean_down_spell_h": round(sum(b - a for a, b in gaps) / gaps_n / HOUR, 2) if gaps_n else None,
           "npm_releases_challenged": len(rows), "of_which_first_releases": len(first), "of_which_updates": len(rows) - len(first),
           "first_releases_set_aside_as_empty": len(inert_new),
           "labelled_malicious": sum(1 for r in rows if r[5] == 1 or r[6] == 1),
           "per_up_hour": {"challenged": round(len(rows) / up_h, 1), "first_releases_challenged": round(len(first) / up_h, 1),
                           "updates_challenged": round((len(rows) - len(first)) / up_h, 1),
                           "first_releases_set_aside": round(len(inert_new) / up_h, 1)},
           "per_full_day": {"challenged": round(24 * len(rows) / up_h), "first_releases_challenged": round(24 * len(first) / up_h),
                            "updates_challenged": round(24 * (len(rows) - len(first)) / up_h),
                            "first_releases_set_aside": round(24 * len(inert_new) / up_h)}}
    # what the registry produces, from the validator's own sample: updates are taken at 5%
    out["updates_published_per_day_in_the_registry_est"] = round(24 * (len(rows) - len(first)) / up_h / UPDATE_SAMPLE)
    meta = lambda r: json.loads(r[4])["metadata"] | {"name": r[3]}
    return out | {"_up": up, "_since": since, "_items": {(r[3], json.loads(r[4])["version"]) for r in every},
                  "_benign_updates": [(meta(r), r[7]) for r in rows if not r[0] and not (r[5] == 1 or r[6] == 1)],
                  "_benign_first": [(meta(r), r[7]) for r in rows if r[0] and not (r[5] == 1 or r[6] == 1)]}


# ---------------------------------------------------------------- free registry facts

def one_edit_away(name: str) -> set[str]:
    """Every name one deletion, substitution (as a wildcard) or swap of neighbours from ``name``, and the name itself."""
    out = {name}
    for i in range(len(name)):
        out.add(name[:i] + name[i + 1:])
        out.add(name[:i] + "*" + name[i + 1:])
        if i + 1 < len(name) and name[i] != name[i + 1]:
            out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:])
    return out


class Squat:
    """A name one edit (insertion, deletion, substitution, swap) or only separators away from a popular package,
    and not that package. Needs nothing but the name."""
    def __init__(self, popular: list[str]):
        self.popular = {p.lower() for p in popular}
        self.variants: dict[str, set[str]] = {}
        for p in self.popular:
            for v in one_edit_away(p):
                self.variants.setdefault(v, set()).add(p)
        self.flat = {self.flat_of(p): p for p in self.popular}

    @staticmethod
    def flat_of(n: str) -> str:
        return re.sub(r"[-_.]", "", n.split("/", 1)[-1])

    def __call__(self, name: str) -> bool:
        n = name.lower()
        if n in self.popular or len(n) < 5:
            return False
        if self.flat.get(self.flat_of(n), n) != n:
            return True
        if n in self.variants or any(p in self.popular for p in (n[:i] + n[i + 1:] for i in range(len(n)))):
            return True
        return any((n[:i] + "*" + n[i + 1:]) in self.variants for i in range(len(n)))


def facts_of_release(row: list, squat: Squat) -> dict:
    name, _v, _p, _q, first, prior, age, publisher, scripts, deps, repo, prov = row[:12]
    return {"first": bool(first), "few_before": prior <= 4, "few_before_7": prior <= 6, "young": age is not None and age < 7 * DAY,
            "unscoped": not name.startswith("@"), "scripts": None if scripts is None else bool(scripts), "squat": squat(name)}


def facts_of_item(meta: dict, published: float, squat: Squat) -> dict:
    from groundtruth.osv import parse_ts
    created = meta.get("created")
    age = published - parse_ts(created).timestamp() if created else None
    prior = (meta.get("version_count") or 1) - 1
    name = meta.get("name", "")
    return {"first": bool(meta.get("first_publish_of_name")), "few_before": prior <= 4, "few_before_7": prior <= 6,
            "young": age is not None and age < 7 * DAY, "unscoped": not name.startswith("@"),
            "scripts": bool(meta.get("install_scripts")), "squat": squat(name)}


# ---------------------------------------------------------------- the replay

def uptime_schedule(rng: random.Random, start: float, end: float, u: float, down_mean_h: float) -> list[tuple[float, float]]:
    """Alternating up and down spells (exponential) with a share ``u`` up; starts up."""
    up_mean = down_mean_h * HOUR * u / (1 - u) if u < 1 else 1e12
    t, spells = start, []
    while t < end:
        a = t + rng.expovariate(1 / up_mean)
        spells.append((t, min(a, end)))
        t = a + rng.expovariate(1 / (down_mean_h * HOUR))
    return spells


class Schedule:
    def __init__(self, spells: list[tuple[float, float]]):
        self.starts = [a for a, _ in spells]
        self.ends = [b for _, b in spells]

    def up(self, t: float) -> bool:
        i = bisect_right(self.starts, t) - 1
        return i >= 0 and t < self.ends[i]

    def next_up(self, t: float) -> float | None:
        i = bisect_right(self.starts, t)
        return self.starts[i] if i < len(self.starts) else None


def clusters(rows: list[list]) -> list[list[list]]:
    """Releases that share a scope, a numbered name, or a publisher are one event; also releases published in the
    same hour with no publisher on record (the registry forgets who published removed malware)."""
    parent: dict = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    keys = []
    for r in rows:
        mine = find(("name", stem(r[0])))
        who = r[7] if r[7] and r[7] not in SHARED_PUBLISHERS else f"hour-{int(r[2] // HOUR)}"
        parent[find(("who", who))] = mine
        keys.append(mine)
    groups: dict = {}
    for r, k in zip(rows, keys):
        groups.setdefault(find(k), []).append(r)
    return list(groups.values())


def distinct(rows: list[list]) -> int:
    return len(clusters(rows))


def looked_at(rows: list[list], option: dict, sched: Schedule, rng: random.Random, rates: dict,
              lo: float, hi: float) -> list[tuple[list, float]]:
    """The malicious releases published between ``lo`` and ``hi`` that the validator looked at before their answer was
    public, with the time it looked."""
    seen = []
    for r in rows:
        at, public, first = r[2], r[3], bool(r[4])
        if at < lo or at > hi or not (ANSWERABLE_S <= public - at <= MATURE_DAYS * DAY):
            continue
        looked = None
        if sched.up(at):
            if first or option["picks_update"](r, rng, rates):
                looked = at
        elif first and option.get("catch_up_h"):
            back = sched.next_up(at)
            if back is not None and back - at <= option["catch_up_h"] * HOUR:
                looked = back
        if looked is not None and looked + 300 < public:       # asked before the answer was public
            seen.append((r, looked))
    return seen


def replay(rows: list[list], option: dict, u: float, down_mean_h: float, start: float, rng: random.Random,
           longest: int, rates: dict) -> int | None:
    """Days until K distinct malicious releases are in the gate's window, for a validator started at ``start``."""
    end = start + (longest + WINDOW_DAYS + 2) * DAY
    sched = Schedule(uptime_schedule(rng, start, end, u, down_mean_h))
    seen = looked_at(rows, option, sched, rng, rates, start, start + longest * DAY)
    for n in range(1, longest + 1):
        t = start + n * DAY
        until = t - PROVISIONAL_H * HOUR
        known = [r for r, looked in seen if max(start, until - WINDOW_DAYS * DAY) < r[2] <= until and r[3] <= t]
        if distinct(known) >= K:
            return n
    return None


def daily_rate(rows: list[list], option: dict, u: float, down_mean_h: float, first_day: float, last_day: float,
               rates: dict, seeds: int = 12) -> dict:
    """Distinct malicious releases per day that a validator with this uptime would hold, from 14-day windows."""
    per_day, counts = [], []
    for seed in range(seeds):
        rng = random.Random(f"{option['name']}|{u}|rate|{seed}")
        sched = Schedule(uptime_schedule(rng, first_day, last_day, u, down_mean_h))
        seen = looked_at(rows, option, sched, rng, rates, first_day, last_day)
        t = first_day + (WINDOW_DAYS + 1) * DAY
        while t <= last_day - MATURE_DAYS * DAY:
            known = [r for r, _ in seen if t - WINDOW_DAYS * DAY < r[2] <= t]
            counts.append(distinct(known))
            t += DAY
        per_day.append(len(seen))
    return {"distinct_in_14_days": round(statistics.fmean(counts), 1), "distinct_per_day": round(statistics.fmean(counts) / WINDOW_DAYS, 2),
            "windows_with_at_least_20": round(sum(c >= K for c in counts) / len(counts), 3)}


def quantile(v: list[float], q: float) -> float:
    v = sorted(v)
    return v[min(len(v) - 1, int(q * len(v)))]


def projection(rows: list[list], option: dict, u: float, down_mean_h: float, rates: dict,
               first_day: float, last_day: float, longest: int = 21, seeds: int = 12) -> dict:
    took, starts = [], []
    s = first_day
    while s + (longest + 2) * DAY <= last_day:
        starts.append(s)
        s += DAY
    for i, s in enumerate(starts):
        for seed in range(seeds):
            r = replay(rows, option, u, down_mean_h, s, random.Random(f"{option['name']}|{u}|{i}|{seed}"), longest, rates)
            took.append(r if r is not None else longest + 1)
    miss = sum(n > longest for n in took) / len(took)
    return {"starts": len(starts), "runs": len(took), "median_days": quantile(took, .5) if quantile(took, .5) <= longest else None,
            "p90_days": quantile(took, .9) if quantile(took, .9) <= longest else None, "share_not_reached": round(miss, 3), "within_days": longest}


# ---------------------------------------------------------------- analysis

def load_rows() -> dict:
    return json.loads(RELEASES.read_text(encoding="utf-8"))


def per_day_distinct(rows: list[list], days: float, end: float) -> dict:
    """Distinct (one per campaign) answerable malicious releases per day, from gate-sized windows."""
    ok = [r for r in rows if ANSWERABLE_S <= r[3] - r[2] <= MATURE_DAYS * DAY]
    out = {}
    for name, sel in (("all", ok), ("first_releases", [r for r in ok if r[4]]), ("updates", [r for r in ok if not r[4]])):
        counts = []
        t = end - MATURE_DAYS * DAY
        while t - WINDOW_DAYS * DAY >= end - days * DAY:
            counts.append(distinct([r for r in sel if t - WINDOW_DAYS * DAY < r[2] <= t]))
            t -= DAY
        out[name] = {"releases_per_day": round(len([r for r in sel if end - days * DAY < r[2] <= end - MATURE_DAYS * DAY]) / (days - MATURE_DAYS), 2),
                     "distinct_in_14_days_mean": round(statistics.fmean(counts), 1) if counts else None,
                     "distinct_per_day": round(statistics.fmean(counts) / WINDOW_DAYS, 2) if counts else None}
    return out


FILTERS = {
    # a feed row's revision stands in for "few versions before": a package at revision 8 or lower has at most about 6
    "few_versions": lambda f: f["few_before"],
    "new_package_unscoped": lambda f: f["few_before_7"] and f["young"] and f["unscoped"],
}
BLIND = 0.01                  # updates still taken at random, whatever the facts say, to see what the facts miss
WAVE_DAYS = (37, 14)          # a period of many first releases: from 37 to 14 days ago
QUIET_DAYS = (13, 4)          # the days since, as complete as the advisories allow


def make_option(name: str, *, filt: str | None = None, catch_up_h: float = 0) -> dict:
    """``filt``: free facts that decide which updates are challenged, plus ``BLIND`` of the rest, at no more updates a
    day than the 5% blind sample takes. None: that blind sample."""
    def picks(r: list, rng: random.Random, rates: dict) -> bool:
        if filt is None:
            return rng.random() < UPDATE_SAMPLE
        if FILTERS[filt](facts_of_release(r, rates["_squat"])):
            return rng.random() < rates["take"][filt]
        return rng.random() < BLIND
    return {"name": name, "filt": filt, "picks_update": picks, "catch_up_h": catch_up_h}


def measure_filters(rows: list[list], benign: list[tuple[dict, float]], squat: Squat) -> dict:
    """Share of malicious updates and of the benign updates we challenged that each fact passes, and the share of the
    ones that pass to take so that the updates challenged in a day are no more than the 5% sample takes."""
    pos = [r for r in rows if not r[4] and ANSWERABLE_S <= r[3] - r[2] <= MATURE_DAYS * DAY]
    fp = [facts_of_release(r, squat) for r in pos]
    fb = [facts_of_item(m, at, squat) for m, at in benign]
    known = [f["scripts"] for f in fp if f["scripts"] is not None]
    share = lambda fs, fn: sum(map(fn, fs)) / len(fs)
    out = {"malicious_updates": len(pos), "benign_updates": len(fb), "malicious_updates_with_a_manifest_left": len(known),
           "single_facts": {}, "filters": {}, "take": {}}
    for k in ("few_before", "few_before_7", "young", "unscoped", "squat"):
        out["single_facts"][k] = {"malicious": round(share(fp, lambda f: f[k]), 3), "benign": round(share(fb, lambda f: f[k]), 4)}
    out["single_facts"]["install_script"] = {"malicious": round(sum(known) / len(known), 3) if known else None, "benign": round(share(fb, lambda f: f["scripts"]), 4),
                                             "malicious_n": len(known)}
    for name, fn in FILTERS.items():
        mp, bp = share(fp, fn), share(fb, fn)
        take = min(1.0, (UPDATE_SAMPLE - BLIND * (1 - bp)) / bp) if bp else 0.0
        out["take"][name] = take
        out["filters"][name] = {"share_of_malicious_updates_passed": round(mp, 3), "share_of_benign_updates_passed": round(bp, 4),
                                "lift": round(mp / bp, 1) if bp else None, "take": round(take, 3),
                                "updates_challenged_share": round(take * bp + BLIND * (1 - bp), 4),
                                "malicious_updates_seen_share": round(mp * take + BLIND * (1 - mp), 3)}
    return out


# ---------------------------------------------------------------- is the selection rule more than a fit to what was seen?

def raw_of_release(r: list) -> tuple:
    """(versions before this one, age of the package in seconds when it was published, unscoped)"""
    return r[5], r[6], not r[0].startswith("@")


def raw_of_item(meta: dict, published: float) -> tuple:
    from groundtruth.osv import parse_ts
    created = meta.get("created")
    return (meta.get("version_count") or 1) - 1, (published - parse_ts(created).timestamp()) if created else None, not meta.get("name", "").startswith("@")


def rule_passes(rule: tuple, raw: tuple) -> bool:
    prior, age, unscoped = raw
    most_prior, oldest_days, scoped_ok = rule
    if prior is None or prior > most_prior or not (unscoped or scoped_ok):
        return False
    return oldest_days is None or (age is not None and age < oldest_days * DAY)


RULE_GRID = [(p, a, sc) for p in range(0, 13) for a in (1, 2, 3, 7, 14, 30, 90, None) for sc in (False, True)]
THE_RULE = (selection.MAX_PRIOR_VERSIONS, selection.MAX_PACKAGE_AGE_S / DAY, False)
MOST_BENIGN_PASSING = 0.0404          # take all that pass and the blind sample of the rest: 5% of updates at most


def score_rule(rule: tuple, mal: list[list], benign: list[tuple], groups: list[list[list]]) -> dict:
    hit = [r for r in mal if rule_passes(rule, raw_of_release(r))]
    live = [g for g in groups if any(rule_passes(rule, raw_of_release(r)) for r in g)]
    bp = sum(rule_passes(rule, b) for b in benign) / len(benign)
    return {"malicious_updates": len(mal), "passed": len(hit), "capture": len(hit) / len(mal) if mal else None,
            "campaigns": len(groups), "campaigns_passed": len(live), "campaign_capture": len(live) / len(groups) if groups else None,
            "benign_passed": bp, "updates_challenged_share": bp + selection.BLIND_SHARE * (1 - bp)}


def interval(rule: tuple, groups: list[list[list]], seed: str, draws: int = 2000) -> dict:
    """95% interval for the capture, resampling whole campaigns (the releases of one campaign are not independent)."""
    rng = random.Random(seed)
    per = [(len(g), sum(rule_passes(rule, raw_of_release(r)) for r in g), any(rule_passes(rule, raw_of_release(r)) for r in g)) for g in groups]
    caps, ccaps = [], []
    for _ in range(draws):
        pick = [per[rng.randrange(len(per))] for _ in per]
        caps.append(sum(p[1] for p in pick) / sum(p[0] for p in pick))
        ccaps.append(sum(p[2] for p in pick) / len(pick))
    return {"capture_95": [round(quantile(caps, .025), 3), round(quantile(caps, .975), 3)],
            "campaign_capture_95": [round(quantile(ccaps, .025), 3), round(quantile(ccaps, .975), 3)]}


def fit_rule(mal: list[list], benign: list[tuple], groups: list[list[list]]) -> tuple:
    """The rule with the most campaigns caught (then the most releases, then the fewest benign) among those that
    keep the updates challenged within what 5% takes."""
    best = None
    for rule in RULE_GRID:
        s = score_rule(rule, mal, benign, groups)
        if s["benign_passed"] > MOST_BENIGN_PASSING:
            continue
        key = (s["campaigns_passed"], s["passed"], -s["benign_passed"])
        if best is None or key > best[0]:
            best = (key, rule)
    return best[1]


def describe(rule: tuple) -> str:
    p, a, sc = rule
    return f"at most {p} versions before" + (f", package under {a:g} days old" if a else "") + ("" if sc else ", unscoped")


def validate(db: Path, api: str, write: bool) -> dict:
    """Fit the rule on one period and test it on the other, both ways. Malicious: answerable updates (a first release is
    always challenged). Benign: the updates the validator challenged since it started (the one period there is any record of)."""
    rows = load_rows()["releases"]
    side = validator_side(db, api)
    benign = [raw_of_item(m, at) for m, at in side["_benign_updates"]]
    now = time.time()
    periods = {"wave": (now - WAVE_DAYS[0] * DAY, now - WAVE_DAYS[1] * DAY), "quiet": (now - QUIET_DAYS[0] * DAY, now - QUIET_DAYS[1] * DAY)}
    ok = lambda r: ANSWERABLE_S <= r[3] - r[2] <= MATURE_DAYS * DAY
    mal = {k: [r for r in rows if lo <= r[2] < hi and ok(r) and not r[4]] for k, (lo, hi) in periods.items()}
    groups = {k: clusters(v) for k, v in mal.items()}
    out: dict = {"measured": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now)), "benign_updates_in_sample": len(benign),
                 "benign_sample_from": side["from"], "benign_sample_to": side["to"],
                 "periods": {k: {"from": time.strftime("%Y-%m-%d", time.gmtime(lo)), "to": time.strftime("%Y-%m-%d", time.gmtime(hi)),
                                 "malicious_updates": len(mal[k]), "campaigns": len(groups[k])} for k, (lo, hi) in periods.items()},
                 "rule": describe(THE_RULE), "random_5_percent_capture": UPDATE_SAMPLE}
    out["the_rule_in_each_period"] = {k: {**{a: (round(b, 4) if isinstance(b, float) else b) for a, b in score_rule(THE_RULE, mal[k], benign, groups[k]).items()},
                                           **interval(THE_RULE, groups[k], f"rule|{k}")} for k in periods}
    out["the_rule_in_both"] = {a: (round(b, 4) if isinstance(b, float) else b)
                               for a, b in score_rule(THE_RULE, mal["wave"] + mal["quiet"], benign, groups["wave"] + groups["quiet"]).items()}
    out["fit_then_test"] = {}
    for fit, test in (("wave", "quiet"), ("quiet", "wave")):
        rule = fit_rule(mal[fit], benign, groups[fit])
        out["fit_then_test"][f"fit on {fit}, test on {test}"] = {
            "rule_found": describe(rule), "same_as_the_rule": rule == THE_RULE,
            "on_the_fitting_period": {a: (round(b, 4) if isinstance(b, float) else b) for a, b in score_rule(rule, mal[fit], benign, groups[fit]).items()},
            "on_the_other_period": {**{a: (round(b, 4) if isinstance(b, float) else b) for a, b in score_rule(rule, mal[test], benign, groups[test]).items()},
                                    **interval(rule, groups[test], f"{fit}|{test}")},
            "the_rule_on_the_other_period": round(score_rule(THE_RULE, mal[test], benign, groups[test])["capture"], 4)}
    # first the benign side on its own: does the share that passes hold from day to day?
    days = {}
    for d in range(int(side["hours_total"] // 24)):
        sub = [(m, at) for m, at in side["_benign_updates"] if at >= side["_since"] + d * DAY and at < side["_since"] + (d + 1) * DAY]
        if len(sub) > 100:
            days[f"day {d + 1}"] = {"updates": len(sub), "passing_share": round(sum(rule_passes(THE_RULE, raw_of_item(m, at)) for m, at in sub) / len(sub), 4)}
    out["benign_passing_share_by_day"] = days
    if write:
        VALIDATION.write_text(json.dumps(out, indent=1), encoding="utf-8", newline="\n")
    return out


def since_start(rows: list[list], advisories_db: Path, side: dict) -> dict:
    """Of the advisories published since the validator started, which malicious versions it would have seen at publish
    time with full uptime and full coverage of new packages, and which it did see."""
    start, up, items = side["_since"], side["_up"], side["_items"]
    c = sqlite3.connect(f"file:{advisories_db}?mode=ro", uri=True)
    adv = c.execute("SELECT id, name, versions, published_ns FROM advisory WHERE ecosystem='npm' AND withdrawn=0 AND published_ns >= ?",
                    (int(start * 1e9),)).fetchall()
    names = {a[1] for a in adv}
    mine = [r for r in rows if r[0] in names and r[2] >= start]
    soon = [r for r in mine if r[3] - r[2] < ANSWERABLE_S]
    answerable = [r for r in mine if ANSWERABLE_S <= r[3] - r[2] <= MATURE_DAYS * DAY]
    first = [r for r in answerable if r[4]]
    upd = [r for r in answerable if not r[4]]
    seen = [r for r in answerable if up(r[2] - 60, r[2] + 60) > 100]
    now = time.time()
    return {"since": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(start)), "days": round((now - start) / DAY, 2),
            "advisories_published_since": len(adv), "names": len(names),
            "malicious_versions_published_since": len(mine), "first_releases": sum(1 for r in mine if r[4]), "updates": sum(1 for r in mine if not r[4]),
            "public_before_anyone_could_answer": len(soon), "answerable": len(answerable),
            "answerable_first_releases": len(first), "answerable_updates": len(upd),
            "distinct_answerable": distinct(answerable), "distinct_first_releases": distinct(first), "distinct_updates": distinct(upd),
            "answerable_published_while_the_validator_was_up": len(seen),
            "expected_seen_with_full_uptime_and_all_new_packages": round(len(first) + UPDATE_SAMPLE * len(upd), 1),
            "expected_seen_at_the_measured_uptime": round(sum(1 for r in seen if r[4]) + UPDATE_SAMPLE * sum(1 for r in seen if not r[4]), 1),
            "actually_challenged_and_malicious": sum(1 for r in answerable if (r[0], r[1]) in items)}


def period_rate(rows: list[list], option: dict, u: float | None, down_h: float, lo: float, hi: float, rates: dict, seeds: int = 40) -> dict:
    """What a validator with uptime ``u`` (None: always up and looking at everything) holds, per day, from releases published in [lo, hi]."""
    days = (hi - lo) / DAY
    answerable = lambda r: ANSWERABLE_S <= r[3] - r[2] <= MATURE_DAYS * DAY
    if u is None:
        seen = [r for r in rows if lo <= r[2] <= hi and answerable(r)]
        return {"answerable_per_day": round(len(seen) / days, 2), "distinct_per_day": round(distinct(seen) / days, 2)}
    rel, dis, win = [], [], []
    for seed in range(seeds):
        rng = random.Random(f"{option['name']}|{u}|{int(lo // DAY)}|{seed}")
        sched = Schedule(uptime_schedule(rng, lo, hi, u, down_h))
        seen = [r for r, _ in looked_at(rows, option, sched, rng, rates, lo, hi)]
        rel.append(len(seen) / days)
        if days >= WINDOW_DAYS:
            ends = [lo + (WINDOW_DAYS + k) * DAY for k in range(int(days - WINDOW_DAYS) + 1)]
            counts = [distinct([r for r in seen if e - WINDOW_DAYS * DAY < r[2] <= e]) for e in ends]
            dis.append(statistics.fmean(counts) / WINDOW_DAYS)
            win.append(sum(c >= K for c in counts) / len(counts))
        else:
            dis.append(distinct(seen) / days)
    out = {"answerable_per_day": round(statistics.fmean(rel), 2), "distinct_per_day": round(statistics.fmean(dis), 2)}
    out["distinct_in_14_days"] = round(out["distinct_per_day"] * WINDOW_DAYS, 1)
    if win:
        out["windows_with_20"] = round(statistics.fmean(win), 2)
    return out


# What each step costs, in bytes. Measured; where from is said next to each.
COST = {
    "feed_row": 49,                  # npm changes feed, today's counters: 350 kB for 7,141 changes
    "rows_per_day": 120_000,         # changes seen per hour in the hourly lines (4,800 to 5,500) times 24
    "rows_revision_3_or_less": 0.082, "rows_revision_4_to_8": 0.099,     # share of a sample of 1,709 feed rows
    "new_package_document": 3_317,   # 32 new packages, full document, wire bytes
    "new_package_manifest": 1_339,   # the same 32, /latest
    "young_package_document": 5_100, # 120 packages at revision 4 to 12: mean 5,680; 4 to 8 about 5,100
    "update_document_now": 61_000,   # npm documents 367 MB a day, less new packages, over 5% of the other rows
    "tarballs_real_per_day": 70_000_000,   # 0.42 MB in the 8.7-minute window of 14 December's last measurement
    "tarball_mean": 203_000,         # today's counters: 29.5 MB over 145 files, all real releases
    "inert_check": 6_000,            # an archive that may be empty is small; assumed
    "first_releases_per_hour": 9.6, "set_aside_per_hour": 56.6,          # per hour of uptime, measured above
    "updates_per_day": 82_886,       # updates challenged per up-hour times 24 over the 5% taken
}


def costs_and_calibration(out: dict, reg: dict) -> dict:
    c = COST
    first_day = c["first_releases_per_hour"] * 24
    rows, filt = c["rows_per_day"], out["free_facts"]["filters"]
    docs_new = rows * c["rows_revision_3_or_less"] * c["new_package_document"]
    res = {}
    for name, o in out["options"].items():
        f = o["100%"]
        share = {"now": UPDATE_SAMPLE, "a_catch_up": UPDATE_SAMPLE}.get(name)
        key = "few_versions" if name == "b_few_versions" else "new_package_unscoped"
        if share is None:
            share = filt[key]["updates_challenged_share"]
        challenged = first_day + c["updates_per_day"] * share
        if name in ("now", "a_catch_up"):
            docs = docs_new + rows * (1 - c["rows_revision_3_or_less"]) * UPDATE_SAMPLE * c["update_document_now"]
        else:
            docs = docs_new + rows * c["rows_revision_4_to_8"] * c["young_package_document"] + c["updates_per_day"] * BLIND * c["update_document_now"]
        tar = c["tarballs_real_per_day"] * share / UPDATE_SAMPLE
        catch = {u: (1 - float(u[:-1]) / 100) * 24 * ((c["first_releases_per_hour"] * (c["tarball_mean"] + c["new_package_document"])) +
                  c["set_aside_per_hour"] * c["inert_check"] + 5000 * c["feed_row"] + rows / 24 * c["rows_revision_3_or_less"] * c["new_package_document"])
                 for u in ("27%", "60%", "90%")} if name.startswith("a_") else {}
        res[name] = {"releases_challenged_per_day": round(challenged), "updates_share_challenged": round(share, 4),
                     "real_npm_mb_per_day": round((rows * c["feed_row"] + docs + tar) / 1e6),
                     "catch_up_mb_per_day_at_uptime": {u: round(v / 1e6) for u, v in catch.items()},
                     "share_malicious_of_challenged_pct": {k: round(100 * f[k]["answerable_per_day"] / challenged, 3) for k in ("wave", "quiet")},
                     "distinct_share_pct": {k: round(100 * f[k]["distinct_per_day"] / challenged, 3) for k in ("wave", "quiet")}}
    return res


def analyse(db: Path, api: str, write: bool) -> dict:
    data = load_rows()
    rows = data["releases"]
    squat = Squat(POPULAR.read_text().split())
    now = time.time()
    side = validator_side(db, api)
    benign_updates, benign_first = side.pop("_benign_updates"), side.pop("_benign_first")
    out: dict = {"measured": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now)), "releases_file": data["collected"],
                 "validator": {k: v for k, v in side.items() if not k.startswith("_")}}
    wave = (now - WAVE_DAYS[0] * DAY, now - WAVE_DAYS[1] * DAY)
    quiet = (now - QUIET_DAYS[0] * DAY, now - QUIET_DAYS[1] * DAY)
    ok = lambda r: ANSWERABLE_S <= r[3] - r[2] <= MATURE_DAYS * DAY
    reg = {}
    for label, (lo, hi) in {"wave": wave, "quiet": quiet}.items():
        sel = [r for r in rows if lo <= r[2] < hi and ok(r)]
        n = (hi - lo) / DAY
        reg[label] = {"from": time.strftime("%Y-%m-%d", time.gmtime(lo)), "to": time.strftime("%Y-%m-%d", time.gmtime(hi)),
                      "first_releases_per_day": round(sum(1 for r in sel if r[4]) / n, 2), "updates_per_day": round(sum(1 for r in sel if not r[4]) / n, 2),
                      "distinct_first_per_day": round(distinct([r for r in sel if r[4]]) / n, 2), "distinct_updates_per_day": round(distinct([r for r in sel if not r[4]]) / n, 2)}
    out["registry_malicious_answerable"] = reg
    weeks = {}
    for k in range(5, -1, -1):
        lo, hi = now - (k + 1) * 7 * DAY, now - k * 7 * DAY
        sel = [r for r in rows if lo <= r[2] < hi and ok(r)]
        weeks[time.strftime("%m-%d", time.gmtime(lo)) + " to " + time.strftime("%m-%d", time.gmtime(hi))] = {
            "first_per_day": round(sum(1 for r in sel if r[4]) / 7, 2), "updates_per_day": round(sum(1 for r in sel if not r[4]) / 7, 2)}
    out["by_week"] = weeks
    out["by_week_note"] = "the last week is incomplete: an advisory arrives a median 38 hours, and for one in ten more than 5.5 days, after the release"
    out["since_start"] = since_start(rows, db.parent / "advisories.sqlite", side)
    rates = measure_filters(rows, benign_updates, squat)
    rates["_squat"] = squat
    out["free_facts"] = {k: v for k, v in rates.items() if k not in ("take", "_squat")}
    firsts = [facts_of_item(m, at, squat) for m, at in benign_first]
    mfirst = [facts_of_release(r, squat) for r in rows if r[4] and ok(r)]
    out["squat_on_first_releases"] = {"malicious": round(sum(f["squat"] for f in mfirst) / len(mfirst), 4), "malicious_n": len(mfirst),
                                      "benign_challenged": round(sum(f["squat"] for f in firsts) / len(firsts), 4), "benign_n": len(firsts)}
    down_h = side["mean_down_spell_h"] or 3.8
    options = [make_option("now"), make_option("a_catch_up", catch_up_h=24)]
    options += [make_option(f"b_{f}", filt=f) for f in FILTERS]
    options += [make_option("a_plus_b", filt="new_package_unscoped", catch_up_h=24)]
    table = {}
    for o in options:
        table[o["name"]] = {}
        for u in (0.27, 0.6, 0.9, 1.0):
            table[o["name"]][f"{int(u * 100)}%"] = {"wave": period_rate(rows, o, u, down_h, *wave, rates), "quiet": period_rate(rows, o, u, down_h, *quiet, rates)}
            if u < 1.0:
                table[o["name"]][f"{int(u * 100)}%"]["wave"]["to_20"] = projection(rows, o, u, down_h, rates, wave[0], wave[1], longest=9)
    out["options"] = table
    out["cost_and_calibration"] = costs_and_calibration(out, reg)
    out["everything_seen_by_a_validator_that_never_stops"] = {"wave": period_rate(rows, {}, None, down_h, *wave, rates), "quiet": period_rate(rows, {}, None, down_h, *quiet, rates)}
    if write:
        RESULT.write_text(json.dumps(out, indent=1), encoding="utf-8", newline="\n")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=("collect", "analyse", "validate"))
    ap.add_argument("--days", type=float, default=37)
    ap.add_argument("--db", type=Path)
    ap.add_argument("--api", default="http://127.0.0.1:8001")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    out = (collect(a.days, a.write) if a.what == "collect" else analyse(a.db, a.api, a.write) if a.what == "analyse"
           else validate(a.db, a.api, a.write))
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
