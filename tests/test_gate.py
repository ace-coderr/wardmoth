"""The real-world gate: how often chance passes it, what the cheap strategies get, and what a
passing miner is paid (docs/MECHANISM.md section 7)."""
import json
import math
import random
import string

import pytest

from scripts import audit_rounds
from subnet.protocol.ledger import Ledger, verify_chain
from subnet.scoring.engine import MinerState, Params, shares
from subnet.scoring.gate import one_per_cluster, rank_test
from subnet.validator import gating, settlement
from subnet.validator.store import Store

P = Params()
NS, DAY = 10**9, 86400
NOW = 1_900_000_000 * NS
EACH = P.gate_alpha / (P.gate_hotkeys * P.gate_looks)      # the level the validator tests one miner at


# ---------- the bound ----------

def pass_rate(scores_for, *, alpha, trials=2000, draws=199, seed=1):
    """``scores_for(rnd)`` -> [(malicious scores, benign scores) per stratum]."""
    rnd = random.Random(seed)
    return sum(rank_test(scores_for(rnd), alpha=alpha, draws=draws, seed=str(t))[1] <= alpha
               for t in range(trials)) / trials


def no_skill(draw):
    """Scores drawn the same way for malicious and benign releases, in strata of unequal mix."""
    def make(rnd):
        return [([draw(rnd, s) for _ in range(bad)], [draw(rnd, s) for _ in range(good)])
                for s, (bad, good) in enumerate(((14, 40), (5, 160), (1, 9), (0, 50)))]
    return make


@pytest.mark.parametrize("alpha", [0.05, 0.2])
@pytest.mark.parametrize("draw", [
    lambda rnd, s: rnd.random(),                           # any distribution
    lambda rnd, s: rnd.choice([0.02, 0.02, 0.02, 0.9]),    # mostly tied
    lambda rnd, s: rnd.random() + s,                       # depends on the stratum, not on the label
    lambda rnd, s: rnd.betavariate(0.2, 8),
], ids=["uniform", "ties", "by-stratum", "skewed"])
def test_a_miner_with_no_skill_passes_no_more_often_than_alpha(draw, alpha):
    got = pass_rate(no_skill(draw), alpha=alpha)
    assert got <= alpha + 3 * math.sqrt(alpha * (1 - alpha) / 2000)


def test_constant_answers_cannot_pass_and_no_pairs_cannot_pass():
    flat = [([0.99] * 25, [0.99] * 500), ([0.99] * 5, [0.99] * 50)]
    assert rank_test(flat, alpha=0.05, draws=999, seed="x") == (0.5, 1.0)
    assert rank_test([([0.9] * 30, [])], alpha=0.05, draws=999, seed="x") == (None, 1.0)


def test_skill_passes_at_the_threshold_the_validator_uses():
    rnd = random.Random(2)
    bad = [rnd.uniform(0.3, 1.0) if rnd.random() < 0.8 else rnd.uniform(0, 0.05) for _ in range(P.gate_positives)]
    auc, p = rank_test([(bad, [rnd.uniform(0, 0.05) for _ in range(2000)])],
                       alpha=EACH, draws=P.gate_draws, seed="x")
    assert auc > 0.85 and p <= EACH


def test_the_level_covers_every_look_in_a_window_and_the_draws_can_resolve_it():
    """One evaluation a day looks at the data ``gate_window_days`` times per window."""
    assert P.gate_looks >= P.gate_window_days
    assert math.floor(EACH * (P.gate_draws + 1)) >= 5            # a few permutations may beat a passing miner


def test_a_campaign_counts_once_or_the_bound_would_not_hold():
    """A miner that scores by publisher knows nothing, but one publisher's releases move together."""
    def campaigns(dedupe):
        def make(rnd):
            rows = [(f"{c}-{i}", "npm", f"{c}-{i}", f"publisher-{c}") for c in range(8) for i in range(5)]
            keep = one_per_cluster(rows) if dedupe else {r[0] for r in rows}
            score = {f"publisher-{c}": rnd.random() for c in range(8)}
            bad = [score[r[3]] for r in rows if r[0] in keep]
            return [(bad, [rnd.random() for _ in range(200)])]
        return make
    assert pass_rate(campaigns(False), alpha=0.05) > 0.15          # forty releases, but eight events
    assert pass_rate(campaigns(True), alpha=0.05) <= 0.065


def test_releases_of_one_publisher_scope_or_numbered_name_are_one():
    rows = [("a", "npm", "tool-1", "x"), ("b", "npm", "tool_007", "y"), ("c", "npm", "other", "y"),
            ("d", "npm", "@s/one", "z"), ("e", "npm", "@s/two", "w"),
            ("f", "npm", "vite-plugin", "GitHub Actions"), ("g", "npm", "babel-plugin", "GitHub Actions")]
    kept = one_per_cluster(rows)
    assert len(kept & {"a", "b", "c"}) == 1 and len(kept & {"d", "e"}) == 1 and {"f", "g"} <= kept


# ---------- end to end, from stored records ----------

def world(tmp_path, *, bad=30, benign=600, seed=4):
    """A validator's records with real releases and first looks by several strategies."""
    rnd = random.Random(seed)
    store, ledger = Store(tmp_path / "validator.sqlite"), Ledger(tmp_path / "ledger.sqlite")
    store.put("config", {"params": P.__dict__, "maturity_s": 12 * 3600})
    miners = ["honest", "copycat", "constant", "spammer", "random", "firstrelease", "leech"]

    def answer(cid, hk, p, received):
        e = ledger.append("prediction", {"challenge_id": cid, "miner_hotkey": hk, "received_ns": received,
                                         "abstain": False, "p_ppm": int(round(p * 10**6))}, ts_ns=received)
        store.x("INSERT INTO answers VALUES (?,?,?,?,?,?,?,?,?,?)",
                (cid, hk, 0, int(round(p * 10**6)) / 10**6, 0, received, 1, "m", "[]", e.seq))

    for i in range(bad + benign):
        is_bad = i < bad
        name = "".join(rnd.choice(string.ascii_lowercase) for _ in range(12))
        first = rnd.random() < (0.9 if is_bad else 0.05)
        key = f"npm:{name}@1.0.0"
        published = NOW - int(rnd.uniform(1, 6) * DAY * NS)
        meta = {"first_publish_of_name": first, "publisher": name, "repository": None if rnd.random() < (0.8 if is_bad else 0.17) else "r"}
        store.x("INSERT INTO items(key, ecosystem, name, version, published_ns, release, label, label_ns, source) "
                "VALUES (?,?,?,?,?,?,?,?,'feed')", (key, "npm", name, "1.0.0", published, json.dumps({"metadata": meta}),
                                                    int(is_bad), published + 3600 * NS))
        honest = (rnd.uniform(0.4, 0.99) if rnd.random() < 0.8 else rnd.uniform(0, 0.05)) if is_bad else rnd.uniform(0, 0.05)
        said = {"honest": honest, "copycat": honest, "constant": 0.02, "spammer": 0.99, "random": rnd.random(),
                "firstrelease": 0.9 if first else 0.01, "leech": 0.02}
        for stage in (0, 1):
            cid, issued = f"{i:032x}{stage:032x}", published + (60 + stage * 1800) * NS
            e = ledger.append("challenge", {"challenge": {}, "asked": sorted(miners)}, ts_ns=issued)
            store.x("INSERT INTO challenges VALUES (?,?,?,?,?,?,?,?)", (cid, key, stage, issued, issued, e.seq, 7, 7))
            for n, hk in enumerate(miners):
                # the leech can only copy what has been published: the honest answer, at the second look
                p = honest if stage == 1 and hk == "leech" else said[hk]
                answer(cid, hk, p, issued + (n + 1) * NS)
    return store, ledger


def evaluate(store, ledger, **kw):
    return gating.evaluate(store, ledger, P, provisional_s=12 * 3600, now_ns=NOW, **kw)


def test_only_miners_that_rank_real_releases_pass(tmp_path):
    store, ledger = world(tmp_path)
    steps: list = []
    got = evaluate(store, ledger, progress=lambda: steps.append(1))
    miners = got["miners"]
    assert len(steps) == len(miners)      # one sign of life per miner, so a long run is not taken for a hung one
    assert {hk for hk, v in miners.items() if v["passed"]} == {"honest", "copycat"}
    assert all(v["positives"] == 30 for v in miners.values())
    for hk in ("constant", "spammer", "leech"):              # the leech's copies came after the first look
        assert miners[hk]["auc"] == pytest.approx(0.5) and miners[hk]["p"] == 1.0
    assert miners["firstrelease"]["auc"] == pytest.approx(0.5)       # compared only with other first releases
    # a later copy of the honest miner's first answer passes, and is paid nothing for it
    assert miners["honest"]["originality"] == 1.0 and miners["copycat"]["originality"] == 0.0
    assert settlement.passed_now(store) == {"honest": 1.0, "copycat": 0.0}


def test_without_the_comparison_within_strata_a_first_release_rule_would_pass(tmp_path):
    store, ledger = world(tmp_path)
    releases = gating.window(store, P, NOW, 12 * 3600)
    bad = [0.9 if r["stratum"][0] else 0.01 for r in releases.values() if r["label"] == 1]
    good = [0.9 if r["stratum"][0] else 0.01 for r in releases.values() if r["label"] == 0]
    auc, p = rank_test([(bad, good)], alpha=EACH, draws=P.gate_draws, seed="x")
    assert auc > 0.85 and p <= EACH


def test_a_malicious_release_with_nothing_like_it_does_not_count(tmp_path):
    store, ledger = world(tmp_path)
    releases = gating.window(store, P, NOW, 12 * 3600)
    bad = {k: r["label_ns"] for k, r in releases.items() if r["label"] == 1}
    alone = dict(releases)
    for k in bad:
        alone[k] = {**releases[k], "stratum": (False, True, False, False)}   # no benign release has an install script here
    got = gating.measure(store, ledger, P, alone, bad)
    assert all(v["positives"] == 0 and not v["passed"] and v["auc"] is None for v in got["miners"].values())


def test_too_few_malicious_releases_and_nobody_passes(tmp_path):
    store, ledger = world(tmp_path, bad=P.gate_positives - 1)
    got = evaluate(store, ledger)
    assert not any(v["passed"] or v["p"] is not None for v in got["miners"].values())


def test_the_gate_counts_what_is_public_now_and_only_answers_given_before_it(tmp_path):
    store, ledger = world(tmp_path, bad=30)
    releases = gating.window(store, P, NOW, 12 * 3600)
    late, early = [k for k, r in releases.items() if r["label"] == 0][:2]

    class Advisories:                       # one advisory arrived after the label; one was public before the look
        store = None

        def lookup(self, eco, name, version):
            return name in (late.split(":")[1].split("@")[0], early.split(":")[1].split("@")[0])

        def label(self, *, name, published_ns, **kw):
            ns = published_ns + (7200 if name in late else 1) * NS
            return type("L", (), {"label": 1, "label_ns": ns})()

    labeler = Advisories()
    labeler.store = labeler
    known = gating.known_positives(releases, labeler, NOW)
    assert late in known and early in known
    got = gating.measure(store, ledger, P, releases, known)
    assert late in got["positives"] and early not in got["positives"] and got["releases"] == len(releases) - 1


def test_the_audit_recomputes_the_gate_and_catches_changes(tmp_path):
    store, ledger = world(tmp_path)
    evaluate(store, ledger)
    quiet = lambda *_: None
    assert verify_chain(ledger.entries(), check_signatures=False).ok
    assert audit_rounds.audit(tmp_path, say=quiet) == []
    store.x("UPDATE gate SET passed=1 WHERE hotkey='constant'")
    assert any("disagree" in v for v in audit_rounds.audit(tmp_path, say=quiet))
    store.x("UPDATE gate SET passed=0 WHERE hotkey='constant'")
    store.x("UPDATE answers SET p=0.999 WHERE miner_hotkey='random' AND challenge_id LIKE ?", (f"{0:032x}%",))
    assert any("ledger entry" in v for v in audit_rounds.audit(tmp_path, say=quiet))


# ---------- what passing pays ----------

def test_passing_pays_by_the_proper_score():
    syn = {hk: MinerState(0.5, 9) for hk in ("good", "loud", "other")}
    pay = lambda e: shares({"good": MinerState(e, 9)}, syn, P, {"good": 1.0})["good"]
    synthetic_third = P.synthetic_cap_proven / 3
    assert pay(0.0) == pay(0.4) == pytest.approx((1 - P.synthetic_cap_proven) + synthetic_third)  # as good as a constant: all
    assert pay(-1.0) < pay(-0.3) < pay(0.0)
    claim = 0.25                                                          # twice the constant guess's loss
    paid = P.synthetic_cap - (P.synthetic_cap - P.synthetic_cap_proven) * claim
    assert pay(-1.0) == pytest.approx((1 - paid) * claim + paid / 3)
    assert pay(-60.0) == pytest.approx(P.synthetic_cap / 3, abs=1e-3)     # ranks well and shouts: almost nothing


def test_two_passers_split_and_a_copy_claims_nothing():
    real = {"a": MinerState(0.2, 9), "b": MinerState(-1.0, 9), "copy": MinerState(0.2, 9)}
    got = shares(real, {}, P, {"a": 1.0, "b": 1.0, "copy": 0.0})
    a, b = (1 / 0.8) ** 2, 0.25
    assert got == pytest.approx({"a": a / (a + b), "b": b / (a + b)})
