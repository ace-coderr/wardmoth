"""Name families: groups of releases that probably share an author or a campaign.

A campaign publishes hundreds of near-identical clones; a monorepo publishes dozens of
sibling packages in one burst. Left alone either would dominate a scoring round. The
validator keeps at most ``family_cap`` releases per family per round, chosen by hash so the
choice cannot depend on the label and a publisher cannot steer which clone is kept.
"""
from __future__ import annotations

import hashlib
import re


def family(ecosystem: str, name: str) -> str:
    n = name.lower()
    if n.startswith("@") and "/" in n:
        return f"{ecosystem}:{n.split('/', 1)[0]}"
    toks = [t for t in re.split(r"[-_.]+", n) if t and not t.isdigit()]
    return f"{ecosystem}:{max(toks, key=len) if toks else n}"


def cap_families(keys: list[tuple[str, str, str]], cap: int, salt: str = "") -> set[str]:
    """``keys`` are (item_key, ecosystem, name). Returns the item keys that stay in the round."""
    groups: dict[str, list[str]] = {}
    for key, eco, name in keys:
        groups.setdefault(family(eco, name), []).append(key)
    keep: set[str] = set()
    for members in groups.values():
        members.sort(key=lambda k: hashlib.sha256((salt + k).encode()).hexdigest())
        keep.update(members[:cap])
    return keep
