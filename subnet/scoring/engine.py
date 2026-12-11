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
    ema_alpha: float = 0.25           # weight of the newest round in the moving average
    min_rounds: int = 3               # scored rounds before a miner can earn weight
    min_items: int = 50               # items needed to close a round
    min_positives: int = 3            # malicious items needed to close a round
    sharpen: float = 2.0              # weight = max(0, EMA) ** sharpen
    threshold: float = 0.5            # decision threshold for reported precision / recall


@dataclass(frozen=True)
class Item:
    """One scored challenge: a release at one stage, with its final label."""
    challenge_id: str
    stage: int
    label: int
    label_ns: int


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
    free_abstains = int(math.floor(params.abstain_cap * len(items)))
    out = {m: MinerRound(m) for m in miners}
    used_abstains = {m: 0 for m in miners}

    for it in sorted(items, key=lambda x: x.challenge_id):
        lb = base_loss[it.challenge_id]
        wi = w(it.stage)
        valid: dict[str, Answer] = {}
        for a in by_item.get(it.challenge_id, []):
            if a.miner not in out:
                continue
            if a.commit_ns >= it.label_ns:
                out[a.miner].late += 1          # after the answer was public: worthless
                continue
            prev = valid.get(a.miner)
            if prev is None or a.commit_ns < prev.commit_ns:
                valid[a.miner] = a
        # earlier non-abstaining answers, in commit order, for originality
        ordered = sorted((a for a in valid.values() if a.p is not None), key=lambda a: (a.commit_ns, a.miner))
        for m in miners:
            r = out[m]
            a = valid.get(m)
            if a is None or a.p is None:
                if a is None:
                    r.missing += 1
                else:
                    r.abstained += 1
                used_abstains[m] += 1
                if used_abstains[m] > free_abstains:
                    r.penalised_abstains += 1
                    r.credited += wi * -lb      # as bad as doubling the baseline's loss
                continue
            p = clip(a.p)
            lm = loss(p, it.label, params.beta)
            gain = lb - lm
            earlier = [b for b in ordered if (b.commit_ns, b.miner) < (a.commit_ns, a.miner)]
            orig = 1.0
            for b in earlier:
                orig = min(orig, min(1.0, abs(logit(p) - logit(b.p)) / params.originality_delta))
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
    for r in out.values():
        r.skill = r.credited / denom
    return RoundResult(base, denom / total_w, len(items), sum(it.label for it in items), out)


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
