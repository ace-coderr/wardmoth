"""The "synthetic-only specialist": how much can a miner with no real-world skill earn?

Two specialists run beside the honest miner: the diff attacker (subtracts the registry code it
has indexed and judges what is left) and the template matcher (looks for the public templates'
own strings). Their answers on synthetic variants are the recorded ones from
``scripts/measure_diff_attack.py --predictions``; rounds, averages, the gate and weights are
computed by the validator's own code, once with the weight rule that paid real-world work only to a
positive average (replaced on 2026-12-14) and once with the gate. An offline replay, not a subnet
result.

    python -m scripts.scenario_specialist [--write]

The subnet has not yet seen 20 malicious releases it asked about, so every case with real-world
evidence is **constructed**: what each specialist answers on a real release is what its code does
(0.02 and 0.0), and the honest miner's real-world answers are an assumption stated below.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from pathlib import Path

from subnet.scoring.engine import Answer, Item, MinerState, Params, score_round, shares, update_states
from subnet.scoring.gate import rank_test

REPO = Path(__file__).resolve().parents[1]
PREDICTIONS = REPO / "docs" / "attack-run" / "specialist-predictions.json"
HONEST, DIFF, TEMPLATE = "honest v2", "diff attacker", "template matcher"
MINERS = (HONEST, DIFF, TEMPLATE)
ON_REAL = {DIFF: 0.02, TEMPLATE: 0.0}      # what their code answers for a registry release
PARAMS = Params()
EACH = PARAMS.gate_alpha / (PARAMS.gate_hotkeys * PARAMS.gate_looks)
HONEST_WHEN_GATED = -0.9   # the best the measured false-alarm rate leaves a miner that catches everything


def rule_before(real: dict, synthetic: dict) -> dict[str, float]:
    """The rule the gate replaced: the real-world part (70% or more) went only to a positive
    real-world average, split by its square over at least 0.1², a third per real round up to three."""
    seen = {m: real.get(m, MinerState()).rounds + synthetic.get(m, MinerState()).rounds for m in {*real, *synthetic}}
    squared = lambda pool: {m: x.ema ** 2 for m, x in pool.items() if x.ema > 0 and x.rounds > 0 and seen[m] >= PARAMS.min_rounds}
    syn, rl = squared(synthetic), squared(real)
    denom = max(sum(rl.values()), 0.1 ** 2)
    claim = {m: min(1.0, real[m].rounds / 3) * v / denom for m, v in rl.items()}
    paid = (0.3 - 0.2 * sum(claim.values())) if syn else 0.0
    out = {m: paid * v / sum(syn.values()) for m, v in syn.items()}
    for m, c in claim.items():
        out[m] = out.get(m, 0.0) + (1.0 - paid) * c
    return out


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


def gate_on_window(positives: int = 40, benign: int = 2000) -> dict:
    """Constructed window, answered as in ``real_history``: the honest miner gives 0.7 to two thirds
    of the malicious releases, 0.6 to one benign release in fifty, 0.03 to the rest."""
    rnd = random.Random(7)
    scores = {HONEST: ([0.7 if rnd.random() < 2 / 3 else 0.03 for _ in range(positives)],
                       [0.6 if rnd.random() < 0.02 else 0.03 for _ in range(benign)]),
              **{m: ([p] * positives, [p] * benign) for m, p in ON_REAL.items()}}
    out = {}
    for m, pair in scores.items():
        auc, p = rank_test([pair], alpha=EACH, draws=PARAMS.gate_draws, seed=m)
        out[m] = {"auc": round(auc, 3), "p": p, "passed": p <= EACH}
    return out


def mean_shares(rows: list, real: str, passed: dict, trials: int = 200) -> dict:
    """``real``: "none", "positive" (four constructed rounds) or "negative" (an average of
    HONEST_WHEN_GATED, what the measured false alarms allow at best)."""
    out = {rule: {m: [] for m in (*MINERS, "burned")} for rule in ("before", "with the gate")}
    for t in range(trials):
        rnd = random.Random(1000 + t)
        synthetic = synthetic_history(rows, rnd)
        states = real_history(rnd) if real == "positive" else {}
        if real == "negative":
            states = {HONEST: MinerState(HONEST_WHEN_GATED, 4)}
        by_rule = (("before", rule_before(states, synthetic)),
                   ("with the gate", shares(states, synthetic, PARAMS, passed if real != "none" else {})))
        for rule, got in by_rule:
            for m in MINERS:
                out[rule][m].append(got.get(m, 0.0))
            out[rule]["burned"].append(1.0 - sum(got.values()))
    mean = lambda v: round(statistics.fmean(v), 3)
    return {rule: {m: mean(v) for m, v in by.items()} for rule, by in out.items()}


def run(predictions: Path = PREDICTIONS) -> dict:
    sets = json.loads(predictions.read_text(encoding="utf-8"))["sets"]
    gate = gate_on_window()
    passed = {m: 1.0 for m, v in gate.items() if v["passed"]}
    kinds = (("none", "no real-world evidence yet (the subnet today)"),
             ("negative", f"honest miner's real-world average {HONEST_WHEN_GATED}, constructed"),
             ("positive", "honest miner's real-world average above zero, constructed"))
    return {"scenario": "synthetic-only specialist", "measured": "offline replay, not subnet results",
            "gate on a constructed window of 40 malicious and 2,000 benign releases": gate,
            "cases": {f"{name}, {text}": mean_shares(rows, kind, passed) for name, rows in sets.items() for kind, text in kinds},
            "guarantee": f"hotkeys that have not passed the gate get at most {PARAMS.synthetic_cap:.0%} together"}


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
