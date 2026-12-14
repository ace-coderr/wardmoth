"""The guarantee on weights (docs/MECHANISM.md section 7): whatever a set of hotkeys does on
synthetic challenges, it gets at most ``cap + (1 - cap) * min(1, x)`` of miner emission, where x
is the sum over its members of (real-world average / real_floor)², positive averages only."""
import random

import pytest

from subnet.scoring.engine import Answer, Item, MinerState, Params, score_round, shares, update_states, weights

P = Params()
CAP, PROVEN, FLOOR = P.synthetic_cap, P.synthetic_cap_proven, P.real_floor


def x_of(real, group):
    return sum((max(0.0, real[h].ema) / FLOOR) ** 2 for h in group if h in real)


def bound(real, group):
    return CAP + (1 - CAP) * min(1.0, x_of(real, group))


def random_pool(rnd, hotkeys):
    """Any state a miner could be in: absent, negative, tiny, huge, new."""
    out = {}
    for h in hotkeys:
        if rnd.random() < 0.75:
            ema = rnd.choice([-5.0, -0.2, 0.0, 1e-6, 0.03, 0.1, 0.3, 1.0, rnd.uniform(-1, 1)])
            out[h] = MinerState(ema, rnd.choice([0, 1, 2, 3, 10]))
    return out


def test_bound_holds_for_every_group_of_hotkeys():
    rnd = random.Random(1)
    for _ in range(20_000):
        hotkeys = [f"h{i}" for i in range(rnd.randint(1, 8))]
        real, syn = random_pool(rnd, hotkeys), random_pool(rnd, hotkeys)
        out = shares(real, syn, P)
        assert sum(out.values()) <= 1 + 1e-9 and all(v >= 0 for v in out.values())
        group = [h for h in hotkeys if rnd.random() < 0.5]
        assert sum(out.get(h, 0.0) for h in group) <= bound(real, group) + 1e-9


def test_no_real_world_skill_earns_at_most_the_cap_however_good_and_however_many():
    """Perfect synthetic scores, a hundred hotkeys, real averages zero, negative or absent."""
    syn = {f"s{i}": MinerState(1.0, 50) for i in range(100)}
    real = {h: MinerState(0.0 if i % 2 else -0.4, 50) for i, h in enumerate(syn) if i % 3}
    for honest, most in (({}, CAP), ({"honest": MinerState(-0.2, 5)}, CAP), ({"honest": MinerState(0.2, 5)}, PROVEN)):
        out = shares({**real, **honest}, syn, P)
        assert sum(out[h] for h in syn) == pytest.approx(most)


def test_the_bound_is_reached_so_it_cannot_be_stated_any_tighter():
    syn = {"specialist": MinerState(0.6, 9)}
    assert shares({}, syn, P)["specialist"] == pytest.approx(CAP)


def test_a_little_real_evidence_cannot_collect_the_whole_real_world_part():
    """One lucky round: a quarter of the skill enters the average and only a third of the part is open."""
    real = {"lucky": MinerState(0.25 * 0.22, 1)}
    syn = {"lucky": MinerState(0.5, 9)}
    got = shares(real, syn, P)["lucky"]
    claim = (1 / 3) * (0.055 / FLOOR) ** 2
    paid = CAP - (CAP - PROVEN) * claim
    assert got == pytest.approx(paid + (1 - paid) * claim)
    assert got < 0.36


# ---------- the honest miner is not starved ----------

def test_synthetic_pay_is_never_gated_on_a_miners_own_real_world_results():
    """Few real positives, an unlucky first real round, or none at all: synthetic pay is the same."""
    syn = {"honest": MinerState(0.3, 9), "other": MinerState(0.3, 9)}
    for real in ({}, {"honest": MinerState(-0.5, 1)}, {"honest": MinerState(0.0, 4), "other": MinerState(-1.0, 4)}):
        assert shares(real, syn, P)["honest"] == pytest.approx(CAP / 2)
    # and when another miner does prove real-world skill, the synthetic part shrinks but never below its floor
    got = shares({"other": MinerState(0.9, 9), "honest": MinerState(-0.5, 9)}, syn, P)["honest"]
    assert got == pytest.approx(PROVEN / 2)


def test_real_world_skill_only_adds_and_grows_with_evidence():
    syn = {"honest": MinerState(0.25, 9), "specialist": MinerState(0.5, 9)}
    before = shares({}, syn, P)["honest"]
    got = [shares({"honest": MinerState(0.2, n), "specialist": MinerState(-0.01, n)}, syn, P) for n in (1, 2, 3)]
    assert before < got[0]["honest"] < got[1]["honest"] < got[2]["honest"]
    # alone with real skill and full evidence: the whole real-world part, and a fifth of the smaller synthetic one
    assert got[2]["honest"] == pytest.approx((1 - PROVEN) + PROVEN * 0.2)
    assert got[2]["specialist"] == pytest.approx(PROVEN * 0.8)          # less than the 0.24 it had with no evidence


def test_weights_add_up_and_burn_what_nobody_earned():
    w = weights({"gone": MinerState(0.9, 9)}, {"a": MinerState(0.4, 9)}, {"a": 3}, burn_uid=0)
    assert w == pytest.approx({0: 0.7, 3: 0.3})                          # a deregistered hotkey takes no share
    assert weights({}, {}, {"a": 3}, burn_uid=0) == {0: 1.0}
    real_only = weights({"a": MinerState(0.4, 9)}, {}, {"a": 3}, burn_uid=0)
    assert real_only == pytest.approx({3: 1.0})                          # no synthetic challenges at all


# ---------- one probability for everything is never skill ----------

def labelled(rnd, n, positives):
    ys = [1] * positives + [0] * (n - positives)
    rnd.shuffle(ys)
    return [Item(f"{i:064x}", rnd.choice([0, 0, 1, 2]), y, label_ns=10_000, release=f"r{i}") for i, y in enumerate(ys)]


def test_a_constant_answer_never_has_positive_skill_whenever_it_joins_or_abstains():
    """Even choosing its abstentions with the labels in hand, and being sent only part of a round."""
    rnd = random.Random(3)
    for _ in range(1500):
        items = labelled(rnd, 50, rnd.choice([3, 4, 10, 25]))
        p = rnd.choice([1e-9, 0.001, 0.02, 0.06, 0.2, 0.5, 0.9, 1.0, rnd.random()])
        sent = [it for it in items if rnd.random() < rnd.choice([0.6, 1.0])]
        skip = rnd.choice(["none", "positives", "random"])
        silent = {it.challenge_id for it in sent
                  if (skip == "positives" and it.label) or (skip == "random" and rnd.random() < 0.2)}
        asked = {it.challenge_id for it in sent}
        items = [Item(it.challenge_id, it.stage, it.label, it.label_ns, it.release,
                      None if it.challenge_id in asked else frozenset()) for it in items]
        answers = [Answer(c, "flat", None if c in silent else p, 1) for c in asked]
        res = score_round(items, answers, ["flat"], P)
        if "flat" in res.miners:
            assert res.miners["flat"].skill <= 1e-9


def test_joining_after_the_malware_has_passed_earns_nothing():
    """The hole this closes: 47 "safe" answers after the last positive used to score +1.0."""
    items = [Item(f"c{i:02d}", 0, int(i < 3), 10_000, f"r{i}", None if i >= 3 else frozenset()) for i in range(50)]
    res = score_round(items, [Answer(f"c{i:02d}", "late", 0.001, i) for i in range(3, 50)], ["late"], P)
    assert res.miners["late"].skill <= 0


def test_a_round_does_not_count_for_a_miner_sent_under_half_of_it():
    items = [Item(f"c{i:02d}", 0, int(i < 3), 10_000, f"r{i}", None if i < 20 else frozenset()) for i in range(50)]
    res = score_round(items, [Answer(f"c{i:02d}", "new", 0.9 if i < 3 else 0.001, i) for i in range(20)], ["new"], P)
    assert "new" not in res.miners and update_states({}, res) == {}


def test_a_miner_answering_one_probability_never_reaches_the_real_world_part():
    """End to end: score many rounds, feed the averages to the weight rule with a good synthetic record."""
    rnd = random.Random(5)
    state = {}
    for _ in range(30):
        items = labelled(rnd, 50, 3)
        res = score_round(items, [Answer(it.challenge_id, "flat", 0.06, 1) for it in items], ["flat"], P)
        state = update_states(state, res, P)
        assert shares(state, {"flat": MinerState(1.0, 9)}, P)["flat"] <= CAP + 1e-9


def test_the_api_reports_where_emission_goes(tmp_path):
    """The dashboard's burned share is the weight rule's own arithmetic."""
    from api.app import emission_split
    from subnet.validator.store import Store
    store = Store(tmp_path / "validator.sqlite")
    store.put("config", {"params": P.__dict__, "maturity_s": 3600})
    store.put("network", {"neurons": [{"hotkey": "a"}]})
    store.x("INSERT INTO miner_state_synthetic VALUES (?,?,?,?)", ("a", 0.4, 5, 1))
    store.x("INSERT INTO miner_state_synthetic VALUES (?,?,?,?)", ("gone", 0.9, 5, 2))
    got = emission_split(store.db, now_ns=2 * 10**18)
    assert (got["synthetic"], got["real"], got["burned"]) == pytest.approx((CAP, 0.0, 1 - CAP))
    assert got["next_real_round"] == {"releases": 0, "malicious": 0, "needed": 3} and got["real_rounds"] == 0
