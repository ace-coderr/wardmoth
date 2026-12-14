"""Round scoring, cross-round EMA and weights.

Pure functions over plain records, so anyone can recompute a validator's
weights from the public ledger. docs/MECHANISM.md states every formula and
names the attack each part stops.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .rules import clip, logit, loss


@dataclass(frozen=True)
class Params:
    beta: float = 4.0                 # miss : false-alarm penalty ratio of the scoring rule
    stage_weights: tuple[float, ...] = (1.0, 0.5, 0.25, 0.125)   # earliness: first look counts most
    abstain_cap: float = 0.2          # share of a round's items a miner may abstain on for free
    originality_delta: float = 1.0    # logit distance at which a later answer earns full credit
    originality_against: str = "skilled"   # whose earlier answers count: "skilled" miners, or "all" (rounds closed before)
    baseline_over: str = "answered"   # the items a miner's constant is taken over: its "answered" ones, or the "round" (before)
    ema_alpha: float = 0.25           # weight of the newest round in the moving average
    min_rounds: int = 3               # scored rounds, of either kind, before a miner can earn weight
    min_sent: float = 0.5             # a round counts for a miner only if it was sent this share of its items
    min_items: int = 50               # items needed to close a round
    min_positives: int = 3            # malicious items needed to close a round
    sharpen: float = 2.0              # weight = max(0, EMA) ** sharpen
    threshold: float = 0.5            # decision threshold for reported precision / recall
    scored_ecosystems: tuple[str, ...] = ("npm",)   # PyPI is monitored and answered but not scored
    family_cap: int = 5               # releases per name family kept in one round (campaign and monorepo bursts)
    synthetic_cap: float = 0.3        # the most of miner emission synthetic rounds can pay, all miners together
    synthetic_cap_proven: float = 0.1     # what that falls to as real-world skill fills the real-world part
    gate_window_days: float = 14     # real releases published this recently are what the gate looks at
    gate_positives: int = 20          # distinct labelled-malicious ones a miner needs before it can pass
    gate_alpha: float = 0.05          # chance, per window, of any no-skill hotkey passing at all, at most
    gate_hotkeys: int = 256           # alpha is shared out over this many, the most a subnet holds
    gate_looks: int = 14              # and over this many evaluations per window (one a day)
    gate_draws: int = 500000          # permutations behind each p-value

    @classmethod
    def from_config(cls, saved: dict) -> "Params":
        """Parameters a validator saved, ignoring names this version no longer has."""
        return cls(**{k: tuple(v) if isinstance(v, list) else v for k, v in saved.items()
                      if k in cls.__dataclass_fields__})


@dataclass(frozen=True)
class Item:
    """One scored challenge: a release at one stage, with its final label."""
    challenge_id: str
    stage: int
    label: int
    label_ns: int
    release: str = ""      # all stages of one release share this; originality spans them
    asked: Optional[frozenset] = None   # miners this challenge was sent to (None = everyone)


@dataclass(frozen=True)
class Answer:
    challenge_id: str
    miner: str             # hotkey
    p: Optional[float]     # None = abstained
    commit_ns: int         # validator receive time (ledger), never miner-claimed


@dataclass
class MinerRound:
    miner: str
    skill: float = 0.0
    credited: float = 0.0
    answered: int = 0
    abstained: int = 0
    missing: int = 0
    late: int = 0                # committed at/after the label time: ignored
    penalised_abstains: int = 0
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    raw_loss: float = 0.0
    originality_sum: float = 0.0
    originality_n: int = 0
    calibration: list = field(default_factory=lambda: [[0, 0.0, 0] for _ in range(10)])  # n, sum p, positives

    def metrics(self) -> dict:
        prec = self.tp / (self.tp + self.fp) if self.tp + self.fp else None
        rec = self.tp / (self.tp + self.fn) if self.tp + self.fn else None
        fpr = self.fp / (self.fp + self.tn) if self.fp + self.tn else None
        return {
            "skill": self.skill, "answered": self.answered, "abstained": self.abstained,
            "missing": self.missing, "late": self.late, "penalised_abstains": self.penalised_abstains,
            "precision": prec, "recall": rec, "false_positive_rate": fpr,
            "tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn,
            "mean_loss": self.raw_loss / self.answered if self.answered else None,
            "originality": self.originality_sum / self.originality_n if self.originality_n else None,
            "calibration": [{"bin": i, "n": n, "mean_p": (sp / n if n else None), "freq": (pos / n if n else None)}
                            for i, (n, sp, pos) in enumerate(self.calibration)],
        }


@dataclass
class RoundResult:
    base_rate: float
    baseline_loss: float
    n_items: int
    n_positives: int
    miners: dict[str, MinerRound]


def score_round(items: list[Item], answers: Iterable[Answer], miners: Iterable[str],
                params: Params = Params()) -> RoundResult:
    by_item: dict[str, list[Answer]] = {}
    for a in answers:
        by_item.setdefault(a.challenge_id, []).append(a)
    miners = sorted(set(miners))
    sw = params.stage_weights

    def w(stage: int) -> float:
        return sw[min(stage, len(sw) - 1)]

    total_w = sum(w(it.stage) for it in items) or 1.0
    base = clip(sum(w(it.stage) * it.label for it in items) / total_w)
    base_loss = {it.challenge_id: loss(base, it.label, params.beta) for it in items}
    denom = sum(w(it.stage) * base_loss[it.challenge_id] for it in items) or 1e-12
    late = {m: 0 for m in miners}

    def was_asked(it: Item, m: str) -> bool:
        return it.asked is None or m in it.asked

    # each miner is judged only on the challenges it was sent (a miner that joined mid-round
    # is not charged for items issued before it existed)
    denom_m = {m: sum(w(it.stage) * base_loss[it.challenge_id] for it in items if was_asked(it, m)) or 1e-12
               for m in miners}
    free_abstains = {m: int(math.floor(params.abstain_cap * sum(1 for it in items if was_asked(it, m))))
                     for m in miners}

    valid_by_item: dict[str, dict[str, Answer]] = {}
    by_release: dict[str, list[Answer]] = {}
    for it in items:
        valid: dict[str, Answer] = {}
        for a in by_item.get(it.challenge_id, []):
            if a.miner not in late:
                continue
            if a.commit_ns >= it.label_ns:
                late[a.miner] += 1              # after the answer was public: worthless
                continue
            prev = valid.get(a.miner)
            if prev is None or a.commit_ns < prev.commit_ns:
                valid[a.miner] = a
        valid_by_item[it.challenge_id] = valid
        by_release.setdefault(it.release or it.challenge_id, []).extend(a for a in valid.values() if a.p is not None)

    def originality(a: Answer, rel: str, sources: set) -> float:
        """1 unless a miner in ``sources`` committed a near-identical answer on this release first.

        "First" uses the miner's claim time: the earliest commit, at any stage, of an
        answer of its own within delta of this one. Restating your own earlier answer at a
        re-check keeps your claim; copying someone's public stage-0 answer at stage 1 does not.
        """
        lp = logit(a.p)
        same = by_release.get(rel, [])
        claim = min(b.commit_ns for b in same if b.miner == a.miner and abs(logit(b.p) - lp) < params.originality_delta)
        claim = min(claim, a.commit_ns)
        o = 1.0
        for b in same:
            if b.miner != a.miner and b.miner in sources and b.commit_ns < claim:
                o = min(o, min(1.0, abs(lp - logit(b.p)) / params.originality_delta))
        return o

    def tally(sources: set) -> dict[str, MinerRound]:
        """One pass over every item, discounting only against answers from ``sources``."""
        out = {m: MinerRound(m, late=late[m]) for m in miners}
        used_abstains = {m: 0 for m in miners}
        # A miner's answers are compared with the best constant over the items it answered, so that
        # one probability for everything can never beat it: not by joining late, not by abstaining.
        base_m = {}
        for m in miners:
            done = [it for it in items if was_asked(it, m)
                    and (a := valid_by_item[it.challenge_id].get(m)) is not None and a.p is not None]
            weight = sum(w(it.stage) for it in done)
            base_m[m] = clip(sum(w(it.stage) * it.label for it in done) / weight) if weight else base
        if params.baseline_over == "round":       # only to recompute rounds closed under it
            base_m = dict.fromkeys(miners, base)
        for it in sorted(items, key=lambda x: x.challenge_id):
            lb = base_loss[it.challenge_id]
            wi = w(it.stage)
            valid = valid_by_item[it.challenge_id]
            for m in miners:
                if not was_asked(it, m):
                    continue
                r = out[m]
                a = valid.get(m)
                if a is None or a.p is None:
                    if a is None:
                        r.missing += 1
                    else:
                        r.abstained += 1
                    used_abstains[m] += 1
                    if used_abstains[m] > free_abstains[m]:
                        r.penalised_abstains += 1
                        r.credited += wi * -lb      # as bad as doubling the baseline's loss
                    continue
                p = clip(a.p)
                lm = loss(p, it.label, params.beta)
                gain = loss(base_m[m], it.label, params.beta) - lm
                orig = originality(Answer(a.challenge_id, a.miner, p, a.commit_ns), it.release or it.challenge_id, sources)
                credited = gain * orig if gain > 0 else gain
                r.credited += wi * credited
                r.answered += 1
                r.raw_loss += lm
                r.originality_sum += orig
                r.originality_n += 1
                flag = p >= params.threshold
                if it.label == 1:
                    r.tp += flag
                    r.fn += not flag
                else:
                    r.fp += flag
                    r.tn += not flag
                b_ = min(9, int(p * 10))
                r.calibration[b_][0] += 1
                r.calibration[b_][1] += p
                r.calibration[b_][2] += it.label
        for m, r in out.items():
            r.skill = r.credited / denom_m[m]
        return out

    # A constant guess has no skill, so it must not be able to claim an answer and leave nothing for
    # those who follow. First score everyone without discounts to see who showed skill at all.
    if params.originality_against == "all":
        sources = set(miners)
    else:
        sources = {m for m, r in tally(set()).items() if r.skill > 1e-9}
    # a miner sent only a small part of the round is not judged on it: a few items are mostly luck
    enough = params.min_sent * len(items)
    results = {m: r for m, r in tally(sources).items() if sum(1 for it in items if was_asked(it, m)) >= enough}
    return RoundResult(base, denom / total_w, len(items), sum(it.label for it in items), results)


@dataclass
class MinerState:
    ema: float = 0.0
    rounds: int = 0


def update_states(states: dict[str, MinerState], result: RoundResult, params: Params = Params()) -> dict[str, MinerState]:
    new = dict(states)
    for m, r in result.miners.items():
        s = new.get(m, MinerState())
        new[m] = MinerState(ema=(1 - params.ema_alpha) * s.ema + params.ema_alpha * r.skill, rounds=s.rounds + 1)
    return new


def shares(real: dict[str, MinerState], synthetic: dict[str, MinerState], params: Params = Params(),
           passed: Optional[dict[str, float]] = None) -> dict[str, float]:
    """Hotkey -> share of miner emission. Whatever is not handed out (1 - the sum) is burned.

    ``passed`` names the hotkeys that pass the real-world gate (gate.py), each with its originality
    in [0, 1]. The two kinds of round pay from separate parts, and only a passing miner can draw on
    the real-world one:

    * synthetic: at most ``synthetic_cap`` for everyone together, split by squared average. It
      is a stand-in while real-world evidence is missing, so it shrinks towards
      ``synthetic_cap_proven`` as passing miners take up the real-world part;
    * real-world: the rest. The gate says who; the proper score says how much. A passing miner's
      quality is ``1 / (1 - E)``, E its real-world average: the best constant guess's loss divided
      by its own. It claims ``originality * quality²`` of the part, and the claims are scaled down
      together if they add to more than one. A well-calibrated miner (E of zero or more) can have it
      all; one that ranks well and shouts claims almost nothing.

    Guarantee: the hotkeys that have not passed get at most ``synthetic_cap`` together, whatever
    their averages are.
    """
    syn, rl = parts(real, synthetic, params, passed)
    return {hk: syn.get(hk, 0.0) + rl.get(hk, 0.0) for hk in {**syn, **rl}}


def parts(real: dict[str, MinerState], synthetic: dict[str, MinerState], params: Params = Params(),
          passed: Optional[dict[str, float]] = None) -> tuple[dict[str, float], dict[str, float]]:
    """(from synthetic rounds, from real-world rounds): each miner's share out of each part."""
    none = MinerState()
    seen = {hk: real.get(hk, none).rounds + synthetic.get(hk, none).rounds for hk in set(real) | set(synthetic)}
    syn = {hk: s.ema ** params.sharpen for hk, s in sorted(synthetic.items())
           if s.ema > 0 and s.rounds > 0 and seen[hk] >= params.min_rounds}
    quality = {}
    for hk, originality in sorted((passed or {}).items()):
        s = real.get(hk, none)
        if s.rounds > 0 and seen[hk] >= params.min_rounds and originality > 0:
            quality[hk] = min(1.0, originality) * (1.0 / (1.0 - min(s.ema, 0.99))) ** params.sharpen
    denom = max(sum(quality.values()), 1.0)
    claim = {hk: v / denom for hk, v in quality.items()}
    paid = params.synthetic_cap - (params.synthetic_cap - params.synthetic_cap_proven) * sum(claim.values())
    paid = paid if syn else 0.0
    # synthetic challenges may never have run (or nobody shows skill on them): real-world then has it all
    return ({hk: paid * v / sum(syn.values()) for hk, v in syn.items()},
            {hk: (1.0 - paid) * c for hk, c in claim.items()})


def weights(real: dict[str, MinerState], synthetic: dict[str, MinerState], uid_of: dict[str, int], burn_uid: int,
            params: Params = Params(), passed: Optional[dict[str, float]] = None) -> dict[int, float]:
    """The weights a validator submits: each registered miner's share, the remainder to ``burn_uid``."""
    registered = [{hk: s for hk, s in pool.items() if hk in uid_of} for pool in (real, synthetic)]
    out: dict[int, float] = {}
    for hk, v in shares(*registered, params, {h: o for h, o in (passed or {}).items() if h in uid_of}).items():
        out[uid_of[hk]] = out.get(uid_of[hk], 0.0) + v
    left = 1.0 - sum(out.values())
    if left > 1e-9:
        out[burn_uid] = out.get(burn_uid, 0.0) + left
    return out
