"""The real-world gate: does a miner rank malicious releases above benign ones better than chance?

A miner passes an evaluation only if, over the real releases of a trailing window, its first-look
answers put the labelled-malicious ones above the labelled-benign ones by more than chance would:
a one-sided Mann-Whitney rank test (its statistic divided by the number of pairs is the AUC).
How much a passing miner is then paid is decided by the proper score (engine.py), not by this.

Three choices make the test hard to pass without looking at a package (docs/MECHANISM.md):

* releases are compared only with releases like them on what the registry says for free (first
  release of the name, install script, linked repository), so ranking by those facts earns nothing;
* one release per publisher, scope and numbered name, so a campaign counts once;
* the p-value is a permutation p-value, exact for any ties, with the permutations drawn from the
  labels themselves, which no miner knows when it answers.

Guarantee: if a miner's answers are independent of which releases are malicious, among releases
of the same stratum, it passes one evaluation with probability at most ``alpha``.
"""
from __future__ import annotations

import hashlib
import math
import random
import re
from typing import Iterable, Optional

SHARED_PUBLISHERS = frozenset(("GitHub Actions",))    # trusted publishing: unrelated packages carry this name


def stem(name: str) -> str:
    """The scope of a scoped package; else the name without its numbers ("tool-007" and "tool-8" are one).
    Tighter than the round's name family, which would call every "-plugin" package the same event."""
    n = name.lower()
    if n.startswith("@") and "/" in n:
        return n.split("/", 1)[0]
    return re.sub(r"[-_.]*\d+", "", n) or n


def one_per_cluster(rows: Iterable[tuple[str, str, str, Optional[str]]]) -> set[str]:
    """``rows`` are (key, ecosystem, name, publisher). Releases that share a scope, a numbered name or
    a publisher are one event, not several; keeps the one of each group whose hash is lowest, whatever its label."""
    rows = sorted(rows, key=lambda r: hashlib.sha256(r[0].encode()).hexdigest())
    parent: dict = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    marks = []
    for key, eco, name, publisher in rows:
        mine = ("name", eco, stem(name))
        if publisher and publisher not in SHARED_PUBLISHERS:
            parent[find(("publisher", eco, publisher))] = find(mine)
        marks.append((key, mine))
    kept, seen = set(), set()
    for key, mine in marks:
        root = find(mine)
        if root not in seen:
            seen.add(root)
            kept.add(key)
    return kept


def midranks(values: list[float]) -> list[float]:
    """Ranks from 1, ties sharing their mean rank."""
    order = sorted(range(len(values)), key=values.__getitem__)
    out = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            out[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return out


def rank_test(strata: list[tuple[list[float], list[float]]], *, alpha: float, draws: int,
              seed: str) -> tuple[Optional[float], float]:
    """``strata``: for each group of like releases, a miner's scores on (malicious, benign) ones.
    Returns (AUC over pairs within a group, one-sided p-value). AUC is None with no such pair.

    The p-value is (exceed + 1) / (drawn + 1), where a draw reassigns which releases of each group
    are malicious. Under the null the observed assignment and the drawn ones are exchangeable, so
    P(p <= a) <= a for every a, ties or not. Drawing stops once p can no longer reach ``alpha``."""
    ranked, observed, pairs, wins = [], 0.0, 0.0, 0.0
    for bad, good in strata:
        if not bad or not good:
            continue                      # nothing to compare within this group
        ranks = midranks(list(bad) + list(good))
        total = sum(ranks[: len(bad)])
        observed += total
        pairs += len(bad) * len(good)
        wins += total - len(bad) * (len(bad) + 1) / 2
        ranked.append((ranks, len(bad)))
    if not pairs:
        return None, 1.0
    rng = random.Random(hashlib.sha256(seed.encode()).digest())
    enough = math.floor(alpha * (draws + 1)) - 1          # most exceedances that still give p <= alpha
    exceed = drawn = 0
    while drawn < draws and exceed <= max(enough, 9):     # a few more than needed, for a usable estimate
        drawn += 1
        exceed += sum(sum(rng.sample(ranks, n)) for ranks, n in ranked) >= observed - 1e-9
    return wins / pairs, (exceed + 1) / (drawn + 1)
