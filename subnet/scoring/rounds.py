"""Which challenges may enter a scoring round.

Pure and deterministic, so the rules can be tested and audited without a chain:

* only ecosystems in ``scored`` count (npm); other feeds are monitored and answered but never scored;
* at most ``family_cap`` releases per name family;
* a challenge issued at or after the release's ``label_ns`` (the moment its answer became public)
  is dropped, so a positive is never already labelled when it is challenged.

Answers are checked separately: the scoring engine ignores any answer whose validator-stamped
receive time is at or after ``label_ns``.
"""
from __future__ import annotations

from collections import Counter
from typing import Callable, Iterable

from .engine import Item
from .families import cap_families


def split_key(key: str) -> tuple[str, str]:
    eco, rest = key.split(":", 1)
    return eco, rest.rsplit("@", 1)[0]


def build_items(labelled: Iterable[dict], challenges: Iterable[dict], asked_of: Callable[[int], frozenset],
                *, family_cap: int, scored: tuple[str, ...] = ("npm",)) -> tuple[list[Item], set, Counter]:
    """``labelled``: dicts with key, label, label_ns. ``challenges``: challenge_id, item_key, stage,
    issued_ns, ledger_seq. Returns (items, miners asked, counts of what was excluded and why)."""
    labels = {r["key"]: r for r in labelled}
    skipped: Counter = Counter()
    in_scope = [k for k in labels if split_key(k)[0] in scored]
    skipped["unscored_ecosystem"] = len(labels) - len(in_scope)
    keep = cap_families([(k, *split_key(k)) for k in in_scope], family_cap)
    skipped["over_family_cap"] = len(in_scope) - len(keep)
    items: list[Item] = []
    asked_all: set = set()
    for c in challenges:
        k = c["item_key"]
        if k not in keep:
            continue
        lab = labels[k]
        if c["issued_ns"] >= lab["label_ns"]:
            skipped["challenged_after_label"] += 1
            continue
        asked = asked_of(c["ledger_seq"])
        asked_all |= asked
        items.append(Item(c["challenge_id"], c["stage"], lab["label"], lab["label_ns"], release=k, asked=asked))
    return items, asked_all, skipped
