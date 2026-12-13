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
    ema_alpha: float = 0.25           # weight of the newest round in the moving average
    min_rounds: int = 3               # scored rounds before a miner can earn weight
    min_items: int = 50               # items needed to close a round
    min_positives: int = 3            # malicious items needed to close a round
    sharpen: float = 2.0              # weight = max(0, EMA) ** sharpen
    threshold: float = 0.5            # decision threshold for reported precision / recall
    scored_ecosystems: tuple[str, ...] = ("npm",)   # PyPI is monitored and answered but not scored
    family_cap: int = 5               # releases per name family kept in one round (campaign and monorepo bursts)
    real_share: float = 0.7           # weight of the real-world average once both pools have rounds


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
                gain = lb - lm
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
    return RoundResult(base, denom / total_w, len(items), sum(it.label for it in items), tally(sources))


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


def combine(real: dict[str, MinerState], synthetic: dict[str, MinerState], params: Params = Params()) -> dict[str, MinerState]:
    """One state per miner from the two pools, which are scored and averaged separately.

    While only one pool has ever closed a round, it counts alone. Once both have, real-world
    labels weigh ``real_share`` and synthetic challenges the rest, for every miner: a miner
    with no average in one pool has zero there."""
    share = {True: params.real_share, False: 1 - params.real_share}
    pools = [(share[True], real), (share[False], synthetic)]
    live = [(w, states) for w, states in pools if states]
    total = sum(w for w, _ in live) or 1.0
    out = {}
    for m in sorted(set(real) | set(synthetic)):
        out[m] = MinerState(ema=sum(w * states.get(m, MinerState()).ema for w, states in live) / total,
                            rounds=sum(states.get(m, MinerState()).rounds for _, states in live))
    return out


def weights_from_states(states: dict[str, MinerState], uid_of: dict[str, int], burn_uid: int,
                        params: Params = Params()) -> dict[int, float]:
    """Hotkey states -> {uid: weight}. With no eligible miner, everything goes to burn_uid."""
    raw = {}
    for hk, s in states.items():
        uid = uid_of.get(hk)
        if uid is None or s.rounds < params.min_rounds or s.ema <= 0:
            continue
        raw[uid] = s.ema ** params.sharpen
    total = sum(raw.values())
    if total <= 0:
        return {burn_uid: 1.0}
    return {uid: v / total for uid, v in raw.items()}
