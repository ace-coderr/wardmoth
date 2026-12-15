"""Measure, offline, what paying synthetic rounds only above a version-diff reference would do.

    python -m scripts.measure_baseline_rule --data <validator data> --artifacts <kept variants> \
        --cache <diff cache> --source-db <validator.sqlite> --private-catalog <file> [--write]

Nothing here changes live scoring.

Current rule: the synthetic part (30% of miner emission) is split by the square of each miner's
positive moving-average skill. Rule under test: the validator runs its own version-diff reference
on every synthetic challenge, and a miner's skill in a round is its score minus the reference's
score on the same challenges, floored at 0. The split is otherwise the same. Shares are of the
synthetic part and come from the validator's own scoring code.

Three sets of data:

* testnet rounds 6-8: the recorded answers of the miners that ran (honest, spammer, lazy, leech,
  late, twin). The control and the two diff attackers are run on the exact variants those miners
  were sent;
* the offline set behind the version-diff table (private templates in use now), where the five
  testnet strategies are reproduced from their code;
* the same offline set with every variant published as a new package with no registry history,
  the attackers retrained on variants of that kind.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import math
import random
import sqlite3
import statistics
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import httpx

from attacks import diff
from feeds import download
from feeds.registry import NPM_REGISTRY, npm_path
from scripts.detector_v2 import REPO, fit_v2, half, soften
from scripts.measure_diff_attack import cached, indexed, variants
from subnet.miner.honest import DETECTORS
from subnet.miner.model import Model
from subnet.protocol.ledger import Ledger
from subnet.protocol.models import Release
from subnet.scoring.engine import Answer, Item, Params, score_round, shares, update_states
from subnet.synthetic import catalog
from subnet.synthetic.build import suitable_base
from subnet.validator import settlement
from subnet.validator.store import Store

PARAMS = Params()
SEED = 23                                   # the seed of the published version-diff measurement
HONEST, CONTROL, RECENT, EVERY = "honest v2", "control", "diff, recent releases", "diff, every source"
MINERS = (HONEST, CONTROL, RECENT, EVERY, "spammer", "lazy", "leech", "late", "twin")
TESTNET_UIDS = {2: HONEST, 3: "spammer", 4: "lazy", 5: "leech", 6: "late", 7: "twin"}
OFFLINE = (CONTROL, RECENT, EVERY)          # never ran on testnet
LIVE = tuple(m for m in MINERS if m not in OFFLINE)
ROUNDS = (6, 7, 8)                          # after the detector upgrade and the spliced variants
RULES = ("current", "above reference: every source", "above reference: recent releases")
REF_OF = {RULES[1]: EVERY, RULES[2]: RECENT}
BLEND, PUSHED = "reference and honest, averaged", "reference, pushed away from 0.5"


def logit(p: float) -> float:
    p = min(1 - 1e-6, max(1e-6, p))
    return math.log(p / (1 - p))


def sigmoid(x: float) -> float:
    return 1 / (1 + math.exp(-x))


def adaptive(kind: str, honest: float, reference: float) -> float:
    """Two answers anyone could give, since the reference is public code. Fixed, not fitted."""
    return sigmoid((logit(honest) + logit(reference)) / 2) if kind == BLEND else sigmoid(2 * logit(reference))


def as_new_package(v):
    meta = {**v.release.metadata, "created": v.release.published_at, "version_count": 1,
            "previous_version": None, "first_publish_of_name": True}
    return dataclasses.replace(v, release=v.release.model_copy(update={"metadata": meta}))


def same_shuffle(recent: list, cache: Path) -> random.Random:
    """The random generator in the state the published measurement left it in. It shuffled the
    recent releases it had at the time; how many there were is recovered from the cached order."""
    first = [Release.model_validate_json(line).key()
             for line in (cache / "recent.jsonl").read_text(encoding="utf-8").splitlines()[:4]]
    for n in range(800, len(recent) + 1):
        order = list(range(n))
        rnd = random.Random(SEED)
        rnd.shuffle(order)
        head = iter(recent[i].key() for i in order[:20])
        if all(key in head for key in first):
            return rnd
    raise SystemExit("cannot reproduce the cached source order")


def read(v_data: bytes, release: Release, index_recent, index_every) -> dict:
    files, _ = diff.contents(v_data)
    return {"whole": diff.features_of(release, list(files.items())),
            RECENT: diff.features_of(release, index_recent.unseen_statements(files)),
            EVERY: diff.features_of(release, index_every.unseen_statements(files))}


class Detectors:
    def __init__(self, train: list, index_recent, index_every):
        rows = [(read(v.data, v.release, index_recent, index_every), v.label) for v in train]
        fitted = lambda key: soften(fit_v2([(r[key], y) for r, y in rows], 30.0, 0.5), 1.0)
        self.models = {CONTROL: (fitted("whole"), "whole"), RECENT: (fitted(RECENT), RECENT),
                       EVERY: (fitted(EVERY), EVERY), HONEST: (Model.load(DETECTORS["v2"][0]), "whole")}

    def answers(self, row: dict) -> dict[str, float]:
        return {name: model.predict(row[key], 0.5) for name, (model, key) in self.models.items()}


def base_releases(keys: list[str], cache: Path, client: httpx.Client) -> tuple[list[bytes], int]:
    """The archives the testnet variants were spliced from, kept as downloaded."""
    folder = cache / "live-bases"
    folder.mkdir(parents=True, exist_ok=True)
    out, lost = [], 0
    for key in keys:
        eco, rest = key.split(":", 1)
        name, version = rest.rsplit("@", 1)
        path = folder / (rest.replace("/", "+") + ".tgz")
        if not path.exists():
            try:
                dist = client.get(f"{NPM_REGISTRY}/{npm_path(name)}/{version}").raise_for_status().json()["dist"]
                path.write_bytes(download.fetch(dist["tarball"], dist.get("integrity"), client=client))
            except (download.UnsafeArchive, httpx.HTTPError, OSError, ValueError, KeyError):
                lost += 1
                continue
        out.append(path.read_bytes())
    return out, lost


def extended(index: diff.Index, archives: list[bytes]) -> diff.Index:
    out = diff.Index()
    out.lines, out.shapes, out.releases = set(index.lines), set(index.shapes), index.releases
    for data in archives:
        try:
            out.add(diff.contents(data)[0])
        except (download.UnsafeArchive, OSError, ValueError):
            continue
    return out


def pool_shares(history: list[dict[str, float]]) -> dict[str, float]:
    """Each miner's part of the synthetic pool after rounds with these skills."""
    states: dict = {}
    for skills in history:
        result = SimpleNamespace(miners={m: SimpleNamespace(skill=s) for m, s in skills.items()})
        states = update_states(states, result, PARAMS)
    paid = shares({}, states, PARAMS, {})
    return {m: paid.get(m, 0.0) / PARAMS.synthetic_cap for m in states}


def judge(rounds: list[tuple[list[Item], list[Answer], dict]], miners: tuple, params: Params = PARAMS) -> dict:
    """One replay of some rounds. Each entry: items, every miner's answers, the references' answers."""
    skills, ref_skills = [], {ref: [] for ref in (EVERY, RECENT)}
    alone = {m: [] for m in miners}              # the same answers with nobody to be discounted against
    for items, answers, refs in rounds:
        result = score_round(items, answers, list(miners), params)
        skills.append({m: r.skill for m, r in result.miners.items()})
        for m in miners:
            alone[m].append(score_round(items, [a for a in answers if a.miner == m], [m], params).miners[m].skill)
        for ref, said in refs.items():
            ref_skills[ref].append(score_round(items, said, ["reference"], params).miners["reference"].skill)
    out = {"current": pool_shares(skills)}
    for rule, ref in REF_OF.items():
        out[rule] = pool_shares([{m: max(0.0, s - b) for m, s in by.items()} for by, b in zip(skills, ref_skills[ref])])
        out[rule + ", floor on the average"] = pool_shares(
            [{m: s - b for m, s in by.items()} for by, b in zip(skills, ref_skills[ref])])
    out["skills"] = {m: statistics.fmean(by.get(m, 0.0) for by in skills) for m in miners}
    out["skills scored alone"] = {m: statistics.fmean(v) for m, v in alone.items()}
    out["reference skill"] = {ref: statistics.fmean(v) for ref, v in ref_skills.items()}
    return out


def averaged(trials: list[dict]) -> dict:
    return {rule: {k: round(statistics.fmean(t[rule].get(k, 0.0) for t in trials), 3) for k in trials[0][rule]}
            for rule in trials[0]}


def testnet(data: Path, artifacts: Path, detectors: Detectors, trials: int, field: tuple = MINERS,
            extra: str | None = None) -> dict:
    """The recorded rounds, with the miners that never ran added at random moments among the others."""
    store = Store(data / "validator.sqlite")
    ledger = Ledger(data / "ledger.sqlite")
    index_recent, index_every = detectors.indexes
    # the settings the validator closed these rounds with, including the synthetic pool's own
    params = settlement.pool_params(Params.from_config((store.get("config") or {}).get("params") or {}), "synthetic")
    prepared, differences = [], []
    for rid in ROUNDS:
        labelled = store.rows("SELECT key, label, label_ns FROM items WHERE round_id=? AND source='synthetic' "
                              "AND key NOT IN (SELECT key FROM excluded)", (rid,))
        items, result, *_ = settlement._score(store, ledger, params, labelled)
        closed = json.loads(store.one("SELECT result FROM rounds WHERE round_id=?", (rid,))["result"])
        differences += [abs(result.miners[hk].skill - v["skill"]) for hk, v in closed.items()]
        if max(differences) > 1e-9:
            raise SystemExit(f"round {rid} does not recompute to what the validator recorded")
        said = {}
        for row in labelled:
            release = Release.model_validate_json(store.one("SELECT release FROM items WHERE key=?", (row["key"],))["release"])
            sha = store.one("SELECT artifact_sha256 FROM sealed WHERE item_key=?", (row["key"],))["artifact_sha256"]
            said[row["key"]] = detectors.answers(read((artifacts / f"{sha}.tgz").read_bytes(), release,
                                                      index_recent, index_every))
        recorded = {it.challenge_id: [a for a in store.rows("SELECT * FROM answers WHERE challenge_id=?", (it.challenge_id,))
                                      if a["uid"] in TESTNET_UIDS] for it in items}
        prepared.append((items, recorded, said))
    names = field + ((extra,) if extra else ())
    out = []
    for t in range(trials):
        rnd = random.Random(1000 + t)
        rounds = []
        for items, recorded, said in prepared:
            answers, refs = [], {EVERY: [], RECENT: []}
            for it in items:
                got = recorded[it.challenge_id]
                lo, hi = min(a["received_ns"] for a in got), max(a["received_ns"] for a in got)
                when = lambda: min(it.label_ns - 1, lo + int(rnd.random() * max(1, hi - lo)))
                answers += [Answer(it.challenge_id, TESTNET_UIDS[a["uid"]], None if a["abstain"] else a["p"], a["received_ns"])
                            for a in got]
                p = said[it.release]
                answers += [Answer(it.challenge_id, m, p[m], when()) for m in OFFLINE if m in field]
                if extra:
                    honest = next((a["p"] for a in got if TESTNET_UIDS[a["uid"]] == HONEST and not a["abstain"]), None)
                    if honest is not None:
                        answers.append(Answer(it.challenge_id, extra, adaptive(extra, honest, p[EVERY]), when()))
                for ref in refs:
                    refs[ref].append(Answer(it.challenge_id, "reference", p[ref], lo))
            everyone = [dataclasses.replace(it, asked=None) for it in items]
            rounds.append((everyone, answers, refs))
        out.append(judge(rounds, names, params))
    offline_vs_recorded = [abs(said[it.release][HONEST] - a["p"]) for items, recorded, said in prepared
                           for it in items for a in recorded[it.challenge_id]
                           if TESTNET_UIDS[a["uid"]] == HONEST and not a["abstain"]]
    result = averaged(out)
    result["honest answers, offline against recorded: mean difference"] = round(statistics.fmean(offline_vs_recorded), 4)
    result["challenges"] = sum(len(p[0]) for p in prepared)
    result["recorded round results recomputed, largest difference"] = max(differences)
    return result


def offline(rows: list[tuple[int, dict]], trials: int, field: tuple = MINERS, extra: str | None = None,
            rounds_each: int = 12, size: int = 40) -> dict:
    """Rounds drawn from the offline set; the testnet strategies answer as their code does."""
    names = field + ((extra,) if extra else ())
    out = []
    for t in range(trials):
        rnd = random.Random(1000 + t)
        rounds = []
        for r in range(rounds_each):
            items, answers, refs = [], [], {EVERY: [], RECENT: []}
            for i, (label, p) in enumerate(rnd.sample(rows, size)):
                it = Item(f"{r:02d}{i:062x}", 0, label, 10**18, release=f"{r}-{i}")
                items.append(it)
                said = {**{m: p[m] for m in (HONEST, *OFFLINE)}, "spammer": 1.0, "lazy": 0.0, "leech": 0.5,
                        "late": None if rnd.random() < 0.2 else 0.0,
                        "twin": sigmoid(logit(p[HONEST]) + rnd.gauss(0, 0.15))}
                if extra:
                    said[extra] = adaptive(extra, p[HONEST], p[EVERY])
                said = {m: v for m, v in said.items() if m in names}
                order = list(said)
                rnd.shuffle(order)
                when = {m: 1000 * i + k for k, m in enumerate(order)}
                when["twin"] = when[HONEST] + 1000                    # it answers a beat later
                answers += [Answer(it.challenge_id, m, v, when[m]) for m, v in said.items() if v is not None]
                for ref in refs:
                    refs[ref].append(Answer(it.challenge_id, "reference", p[ref], 0))
            rounds.append((items, answers, refs))
        out.append(judge(rounds, names))
    result = averaged(out)
    result["variants"] = len(rows)
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, required=True, help="a copy of the validator's data folder")
    ap.add_argument("--artifacts", type=Path, required=True, help="the variants of the recorded rounds")
    ap.add_argument("--cache", type=Path, required=True, help="the sources of the published version-diff measurement")
    ap.add_argument("--private-catalog", required=True)
    ap.add_argument("--source-db", type=Path, required=True, help="the --db the published measurement drew its sources from")
    ap.add_argument("--trials", type=int, default=200)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()

    c = sqlite3.connect(f"file:{a.source_db}?mode=ro", uri=True)
    recent_all = [Release.model_validate_json(r[0])
                  for r in c.execute("SELECT release FROM items WHERE ecosystem='npm' AND source='feed'")]
    recent_all = [r for r in recent_all if suitable_base(r)]
    rnd = same_shuffle(recent_all, a.cache)
    seen = cached(a.cache, "recent", lambda: [])
    sources = cached(a.cache, "sampled", lambda: [])
    if not seen or not sources:
        raise SystemExit("the cache holds no sources; run scripts.measure_diff_attack --cache first")
    test_src = [p for p in sources if half(p[0]) == 1]
    public, private = catalog.load(None)[0], catalog.load(a.private_catalog)[1]
    train = variants("chimera", [p for p in sources if half(p[0]) == 0], public, 200, rnd)
    test = variants("chimera", test_src, private, 200, random.Random(SEED + 1))
    index_recent, index_every = indexed(seen), indexed(seen + sources)
    print(f"{len(train)} variants to train on, {len(test)} to test; indexed {index_recent.releases} and {index_every.releases}", flush=True)

    detectors = Detectors(train, index_recent, index_every)
    rows = [(v.label, detectors.answers(read(v.data, v.release, index_recent, index_every))) for v in test]
    new_train, new_test = [as_new_package(v) for v in train], [as_new_package(v) for v in test]
    retrained = Detectors(new_train, index_recent, index_every)
    new_rows = [(v.label, retrained.answers(read(v.data, v.release, index_recent, index_every))) for v in new_test]

    store = Store(a.data / "validator.sqlite")
    keys = [r["base_key"] for r in store.rows(
        f"SELECT s.base_key FROM sealed s JOIN items i ON i.key=s.item_key WHERE i.round_id IN ({','.join(map(str, ROUNDS))})")]
    bases, lost = base_releases(sorted({k for row in keys for k in row.split()}), a.cache, httpx.Client(timeout=30, follow_redirects=False))
    detectors.indexes = (index_recent, extended(index_every, bases))
    print(f"{len(bases)} testnet sources indexed, {lost} no longer obtainable", flush=True)

    out = {"measured": "offline, on recorded and generated variants; live scoring is unchanged",
           "at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
           "rule under test": "a miner's skill in a round minus the reference's score on the same challenges, floored at 0",
           "shares are of": "the synthetic pool (30% of miner emission); what no miner is paid is burned",
           "testnet sources indexed": len(bases), "testnet sources no longer obtainable": lost,
           "testnet rounds 6-8": testnet(a.data, a.artifacts, detectors, a.trials),
           "offline set": offline(rows, a.trials // 2),
           "offline set, every variant a new package": offline(new_rows, a.trials // 2),
           "without the control and the diff attackers (the field on testnet now)": {
               "testnet rounds 6-8": testnet(a.data, a.artifacts, detectors, a.trials, LIVE),
               "offline set": offline(rows, a.trials // 2, LIVE)},
           "one more miner added to the field on testnet now": {kind: {
               "testnet rounds 6-8": testnet(a.data, a.artifacts, detectors, a.trials, LIVE, kind),
               "offline set": offline(rows, a.trials // 2, LIVE, kind)} for kind in (BLEND, PUSHED)}}
    if a.write:
        (REPO / "docs" / "attack-run" / "baseline-rule.json").write_text(json.dumps(out, indent=1), newline="\n")
    json.dump(out, sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
