import math
import random

import pytest

from subnet.scoring.engine import Answer, Item, MinerState, Params, score_round, update_states, weights
from subnet.scoring.rules import expected_loss, loss


@pytest.mark.parametrize("beta", [1.0, 2.0, 4.0, 8.0])
def test_rule_is_strictly_proper(beta):
    grid = [i / 1000 for i in range(1, 1000)]
    for q in [0.01, 0.05, 0.2, 0.5, 0.8, 0.97]:
        best = min(grid, key=lambda p: expected_loss(p, q, beta))
        assert abs(best - q) <= 0.001
        assert expected_loss(q, q, beta) < expected_loss(min(0.999, q * 1.3), q, beta)
        assert expected_loss(q, q, beta) < expected_loss(q * 0.7, q, beta)


@pytest.mark.parametrize("beta", [1.0, 4.0, 6.0])
def test_miss_costs_beta_times_false_alarm(beta):
    assert loss(0.0, 1, beta) / loss(1.0, 0, beta) == pytest.approx(beta, rel=1e-3)


def test_beta_one_is_half_brier():
    for p in [0.1, 0.4, 0.9]:
        assert loss(p, 1, 1.0) == pytest.approx((1 - p) ** 2 / 2, rel=1e-6)
        assert loss(p, 0, 1.0) == pytest.approx(p ** 2 / 2, rel=1e-6)


def synth(n=400, rate=0.05, seed=7):
    rnd = random.Random(seed)
    items, truth = [], {}
    for i in range(n):
        y = 1 if rnd.random() < rate else 0
        cid = f"{i:064x}"
        items.append(Item(cid, 0, y, label_ns=10_000))
        truth[cid] = y
    return items, truth, rnd


def honest_p(y, rnd):
    # an imperfect but informative detector
    s = rnd.gauss(2.0 if y else -3.0, 1.3)
    return 1 / (1 + math.exp(-s))


def test_cheaters_lose_to_honest():
    items, truth, rnd = synth()
    ans = []
    for it in items:
        ph = honest_p(it.label, rnd)
        ans.append(Answer(it.challenge_id, "honest", ph, commit_ns=100))
        ans.append(Answer(it.challenge_id, "spammer", 1.0, commit_ns=50))
        ans.append(Answer(it.challenge_id, "lazy", 0.0, commit_ns=50))
        ans.append(Answer(it.challenge_id, "copier", min(0.999, max(0.001, ph + rnd.uniform(-0.01, 0.01))), commit_ns=150))
        # late: knows the label but can only commit after it is public
        ans.append(Answer(it.challenge_id, "late", float(it.label), commit_ns=20_000))
        ans.append(Answer(it.challenge_id, "abstainer", None, commit_ns=60))
    res = score_round(items, ans, ["honest", "spammer", "lazy", "copier", "late", "abstainer"])
    s = {m: r.skill for m, r in res.miners.items()}
    assert s["honest"] > 0.3
    assert s["spammer"] < 0 and s["lazy"] <= 0
    assert s["copier"] < 0.1 * s["honest"]          # near-duplicate of an earlier answer: no positive credit
    assert s["late"] < 0 and res.miners["late"].late == len(items)
    assert s["abstainer"] < 0
    for m in s:
        if m != "honest":
            assert s["honest"] > s[m]


def test_any_constant_forecast_has_no_skill():
    items, truth, rnd = synth(seed=3)
    for c in [0.0, 0.01, 0.05, 0.2, 0.5, 1.0]:
        res = score_round(items, [Answer(it.challenge_id, "c", c, 1) for it in items], ["c"])
        assert res.miners["c"].skill <= 1e-9


def test_noisy_copier_still_loses():
    # adds enough noise to escape the originality test: pays in accuracy instead
    items, truth, rnd = synth(n=600, seed=11)
    ans = []
    for it in items:
        ph = honest_p(it.label, rnd)
        lg = math.log(ph / (1 - ph)) + rnd.choice([-1.2, 1.2])
        ans.append(Answer(it.challenge_id, "honest", ph, 100))
        ans.append(Answer(it.challenge_id, "noisy", 1 / (1 + math.exp(-lg)), 150))
    res = score_round(items, ans, ["honest", "noisy"])
    assert res.miners["honest"].skill > res.miners["noisy"].skill


def test_sybil_twins_do_not_multiply_reward():
    items, truth, rnd = synth(seed=5)
    ans = []
    for it in items:
        ph = honest_p(it.label, rnd)
        ans += [Answer(it.challenge_id, "a", ph, 100), Answer(it.challenge_id, "a2", ph, 101)]
    res = score_round(items, ans, ["a", "a2"])
    assert res.miners["a2"].skill <= 0 < res.miners["a"].skill


def test_abstain_cap():
    items, truth, rnd = synth(n=100, seed=9)
    ans = [Answer(it.challenge_id, "m", None if i < 20 else honest_p(it.label, rnd), 1) for i, it in enumerate(items)]
    res = score_round(items, ans, ["m"], Params(abstain_cap=0.2))
    assert res.miners["m"].penalised_abstains == 0
    ans2 = [Answer(it.challenge_id, "m", None if i < 40 else honest_p(it.label, rnd), 1) for i, it in enumerate(items)]
    res2 = score_round(items, ans2, ["m"], Params(abstain_cap=0.2))
    assert res2.miners["m"].penalised_abstains == 20


def test_weights_need_min_rounds_and_positive_ema():
    st = {"a": MinerState(0.4, 3), "b": MinerState(0.2, 5), "c": MinerState(0.9, 2), "d": MinerState(-0.1, 9)}
    w = weights({}, st, {"a": 1, "b": 2, "c": 3, "d": 4}, burn_uid=0)
    assert set(w) == {0, 1, 2} and w[1] == pytest.approx(0.3 * 0.8) and w[2] == pytest.approx(0.3 * 0.2)
    assert w[0] == pytest.approx(0.7)                                    # no real-world result: that part is burned
    assert weights({}, {"d": MinerState(-1, 9)}, {"d": 4}, burn_uid=0) == {0: 1.0}


def test_ema_updates():
    items, truth, rnd = synth(n=200, seed=2)
    res = score_round(items, [Answer(it.challenge_id, "h", honest_p(it.label, rnd), 1) for it in items], ["h"])
    st = update_states({}, res)
    assert st["h"].rounds == 1 and st["h"].ema == pytest.approx(0.25 * res.miners["h"].skill)


def test_cross_stage_copier_gets_no_credit_and_does_not_hurt_source():
    # stage 0 answers become public after the deadline; a copier replays them at stage 1,
    # committing before the honest miner restates its own answer.
    items, truth, rnd = synth(n=300, seed=13)
    staged, ans = [], []
    for it in items:
        rel = it.challenge_id
        s0 = Item(rel[:-1] + "a", 0, it.label, 10_000, release=rel)
        s1 = Item(rel[:-1] + "b", 1, it.label, 10_000, release=rel)
        staged += [s0, s1]
        ph = honest_p(it.label, rnd)
        ans.append(Answer(s0.challenge_id, "honest", ph, 100))
        ans.append(Answer(s0.challenge_id, "copier", 0.05, 100))   # no idea at stage 0
        ans.append(Answer(s1.challenge_id, "copier", ph, 1_000))    # copies the public stage-0 answer
        ans.append(Answer(s1.challenge_id, "honest", ph, 1_100))    # restates its own answer later
    res = score_round(staged, ans, ["honest", "copier"])
    assert res.miners["honest"].originality_sum == res.miners["honest"].originality_n   # always original
    assert res.miners["copier"].skill < 0.1 * res.miners["honest"].skill


def test_late_joiner_judged_only_on_items_it_was_sent():
    items, truth, rnd = synth(n=200, seed=17)
    old = [Item(it.challenge_id, 0, it.label, it.label_ns, asked=frozenset({"a"})) for it in items[:100]]
    new = [Item(it.challenge_id, 0, it.label, it.label_ns, asked=frozenset({"a", "b"})) for it in items[100:]]
    ans = []
    for it in old + new:
        p = honest_p(it.label, rnd)
        ans.append(Answer(it.challenge_id, "a", p, 1))
        if "b" in it.asked:
            ans.append(Answer(it.challenge_id, "b", p, 0))
    res = score_round(old + new, ans, ["a", "b"])
    assert res.miners["b"].missing == 0 and res.miners["b"].penalised_abstains == 0
    assert res.miners["b"].answered == 100


def test_early_constants_cannot_take_the_credit_of_a_skilled_miner():
    """Constant miners answer the instant they are asked. They have no skill, so they claim nothing."""
    items = [Item(f"c{i}", 0, int(i % 2 == 0), 10**18, release=f"r{i}") for i in range(20)]
    answers = []
    for i, it in enumerate(items):
        answers.append(Answer(it.challenge_id, "low", 0.35, 1))
        answers.append(Answer(it.challenge_id, "high", 0.65, 2))
        answers.append(Answer(it.challenge_id, "skilled", 0.65 if it.label else 0.35, 100))
        answers.append(Answer(it.challenge_id, "copier", 0.65 if it.label else 0.35, 200))
    miners = ["low", "high", "skilled", "copier"]
    new = score_round(items, answers, miners, Params()).miners
    old = score_round(items, answers, miners, Params(originality_against="all")).miners
    assert old["skilled"].skill <= 0 < new["skilled"].skill          # the old rule: two constants take everything
    assert new["low"].skill <= 1e-9 and new["high"].skill <= 1e-9
    assert new["copier"].skill <= 1e-9 < new["skilled"].skill        # copying a skilled miner still earns nothing
