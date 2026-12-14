"""The "synthetic-only specialist": how much can a miner with no real-world skill earn?

Two specialists run beside the honest miner: the diff attacker (subtracts the registry code it
has indexed and judges what is left) and the template matcher (looks for the public templates'
own strings). Their answers on synthetic variants are the recorded ones from
``scripts/measure_diff_attack.py --predictions``; rounds, averages and weights are computed by the
validator's own scoring code, once with the weight rule used until 2026-12-14 and once with the
current one. An offline replay, not a subnet result.

    python -m scripts.scenario_specialist [--write]

Real-world rounds have never closed on the subnet, so the cases that include them are
**constructed**: what each specialist answers on a real release is what its code does (0.02 and
0.0), and the honest miner's real-world record is an assumption stated below.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from pathlib import Path

from subnet.scoring.engine import Answer, Item, MinerState, Params, score_round, shares, update_states

REPO = Path(__file__).resolve().parents[1]
PREDICTIONS = REPO / "docs" / "attack-run" / "specialist-predictions.json"
HONEST, DIFF, TEMPLATE = "honest v2", "diff attacker", "template matcher"
MINERS = (HONEST, DIFF, TEMPLATE)
ON_REAL = {DIFF: 0.02, TEMPLATE: 0.0}      # what their code answers for a registry release
PARAMS = Params()


def previous_rule(real: dict, synthetic: dict) -> dict[str, float]:
    """The rule in use until 2026-12-14: one combined average, 0.7 real and 0.3 synthetic once both
    had rounds, otherwise whichever existed; weight by its square after three rounds."""
    live = [(w, s) for w, s in ((0.7, real), (0.3, synthetic)) if s]
    total = sum(w for w, _ in live) or 1.0
    raw = {}
    for m in set(real) | set(synthetic):
        ema = sum(w * s.get(m, MinerState()).ema for w, s in live) / total
        if ema > 0 and sum(s.get(m, MinerState()).rounds for _, s in live) >= PARAMS.min_rounds:
            raw[m] = ema ** 2
    return {m: v / sum(raw.values()) for m, v in raw.items()}


def one_round(labels: list[int], said: dict[str, list[float]], rnd: random.Random, states: dict) -> dict:
    """Score one round with every miner answering every item, in a random commit order."""
    items = [Item(f"{i:064x}", 0, y, label_ns=10**18, release=str(i)) for i, y in enumerate(labels)]
    answers = []
    for i, it in enumerate(items):
        order = list(said)
        rnd.shuffle(order)
        answers += [Answer(it.challenge_id, m, said[m][i], 1000 * i + k) for k, m in enumerate(order)]
    return update_states(states, score_round(items, answers, list(said), PARAMS), PARAMS)


def synthetic_history(rows: list, rnd: random.Random, rounds: int = 12, size: int = 40) -> dict:
    states: dict = {}
    for _ in range(rounds):
        pick = rnd.sample(rows, size)
        states = one_round([r[0] for r in pick], {m: [r[1 + k] for r in pick] for k, m in enumerate(MINERS)}, rnd, states)
    return states


def real_history(rnd: random.Random, rounds: int = 4, size: int = 50, positives: int = 3) -> dict:
    """Constructed. Assumption for the honest miner: flags two of the three malicious releases at 0.7,
    misses one, raises one false alarm at 0.6, and says 0.03 to the rest."""
    states: dict = {}
    for _ in range(rounds):
        labels = [1] * positives + [0] * (size - positives)
        honest = [0.7, 0.7, 0.03] + [0.6] + [0.03] * (size - positives - 1)
        said = {HONEST: honest, DIFF: [ON_REAL[DIFF]] * size, TEMPLATE: [ON_REAL[TEMPLATE]] * size}
        states = one_round(labels, said, rnd, states)
    return states


def mean_shares(rows: list, real_rounds: int, trials: int = 200) -> dict:
    out = {rule: {m: [] for m in (*MINERS, "burned")} for rule in ("previous rule", "current rule")}
    skill = {m: [] for m in MINERS}
    for t in range(trials):
        rnd = random.Random(1000 + t)
        synthetic = synthetic_history(rows, rnd)
        real = real_history(rnd, real_rounds) if real_rounds else {}
        for m in MINERS:
            skill[m].append(synthetic[m].ema)
        for rule, got in (("previous rule", previous_rule(real, synthetic)), ("current rule", shares(real, synthetic, PARAMS))):
            for m in MINERS:
                out[rule][m].append(got.get(m, 0.0))
            out[rule]["burned"].append(1.0 - sum(got.values()))
    mean = lambda v: round(statistics.fmean(v), 3)
    return {"synthetic average": {m: mean(v) for m, v in skill.items()},
            **{rule: {m: mean(v) for m, v in by.items()} for rule, by in out.items()}}


def lucky_guessers(hotkeys: int, real_rounds: int, trials: int = 300, size: int = 50, positives: int = 3) -> dict:
    """The limit of the guarantee: many hotkeys, each flagging one random real release a round, when no
    one else has real-world skill. Luck is real-world "skill" until it runs out."""
    totals = []
    for t in range(trials):
        rnd = random.Random(5000 + t)
        states: dict = {}
        for _ in range(real_rounds):
            labels = [1] * positives + [0] * (size - positives)
            said = {}
            for h in range(hotkeys):
                flag = rnd.randrange(size)
                said[f"g{h}"] = [0.5 if i == flag else 0.001 for i in range(size)]
            states = one_round(labels, said, rnd, states)
        synthetic = {m: MinerState(0.5, 9) for m in states}     # and a good synthetic record besides
        totals.append(sum(shares(states, synthetic, PARAMS).values()))
    totals.sort()
    return {"hotkeys": hotkeys, "real_rounds": real_rounds, "mean_total_share": round(statistics.fmean(totals), 3),
            "95th_percentile": round(totals[int(0.95 * trials)], 3), "worst": round(totals[-1], 3)}


def run(predictions: Path = PREDICTIONS) -> dict:
    sets = json.loads(predictions.read_text(encoding="utf-8"))["sets"]
    cases = {}
    for name, rows in sets.items():
        cases[f"{name}, no real-world round yet (the subnet today)"] = mean_shares(rows, 0)
        cases[f"{name}, four constructed real-world rounds"] = mean_shares(rows, 4)
    return {"scenario": "synthetic-only specialist", "measured": "offline replay, not subnet results",
            "cases": cases,
            "lucky guessers": [lucky_guessers(n, r) for n in (1, 20) for r in (1, 4)],
            "guarantee": f"at most {PARAMS.synthetic_cap:.0%} without a positive real-world average"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    out = run()
    if a.write:
        (REPO / "docs" / "attack-run" / "synthetic-only-specialist.json").write_text(json.dumps(out, indent=1), newline="\n")
    json.dump(out, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
