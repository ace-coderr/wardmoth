"""Which npm updates the validator challenges, decided from facts the registry gives for free.

Most releases are updates to old packages, and nearly all of those are benign, so challenging a random
5% of them leaves the real-world gate (scoring/gate.py) waiting for positives that rarely come. An
update to a young package with a short history is where malicious versions are found far more often
than their share of updates (docs/MECHANISM.md, "When the gate can first open"). So those updates are
challenged, and a small blind sample of all the others, to keep measuring what the facts miss.

Only facts about the package and the release are used: its name, how many versions came before, when it
was first published, and the registry's revision number in the changes feed. Never a label, an advisory,
a score or a miner's answer: the rule has no input from which it could learn what anyone said.
"""
from __future__ import annotations

import random
from datetime import datetime
from typing import Optional

from subnet.protocol.models import Release

HOLDING = "0.0.1-security"      # what npm puts in place of a package it takes down (groundtruth.labeler.SECURITY_HOLDING)
MAX_PRIOR_VERSIONS = 6          # versions published before this one
MAX_PACKAGE_AGE_S = 7 * 86400   # since the package's first version
MAX_REVISION = 8                # a feed row at this revision or lower: a package with at most about six versions before
BLIND_SHARE = 0.01              # of all other updates, taken at random
CANDIDATE_WIRE_LIMIT = 100_000  # a document that needs more bytes than this to read is not a young package's
CATCH_UP_HOURS = 24             # first releases published while the validator was down, looked at on its return
CATCH_UP_SEQ = 450_000          # about a day of the changes feed (17,800 sequence numbers an hour, measured 17 December): the furthest back a catch-up reads


def scoped(name: str) -> bool:
    return name.startswith("@")


def row_may_qualify(name: str, revision: int, first_revision: int) -> bool:
    """From a changes-feed row alone, before any document is fetched: an unscoped package past its first
    revisions but not far past them."""
    return not scoped(name) and first_revision < revision <= MAX_REVISION


def _parse(iso: str) -> Optional[float]:
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return None


def qualifies(rel: Release) -> bool:
    """From the document: unscoped, at most ``MAX_PRIOR_VERSIONS`` versions before this one, first published
    less than ``MAX_PACKAGE_AGE_S`` before this one."""
    m = rel.metadata
    if scoped(rel.name) or m.get("first_publish_of_name"):
        return False
    prior = (m.get("version_count") or 1) - 1
    at, born = _parse(rel.published_at), _parse(m.get("created") or "")
    return prior <= MAX_PRIOR_VERSIONS and at is not None and born is not None and 0 <= at - born < MAX_PACKAGE_AGE_S


def blind(rng: random.Random) -> bool:
    return rng.random() < BLIND_SHARE


def removal(doc: dict, version: str) -> Optional[str]:
    """Why the registry no longer offers this version, if it does not: ``unpublished`` (the package was unpublished),
    ``holding`` (npm replaced it with its security holding package) or ``removed`` (the version is gone). None if served."""
    versions, tags, times = doc.get("versions") or {}, doc.get("dist-tags") or {}, doc.get("time") or {}
    if "unpublished" in times:
        return "unpublished"
    if HOLDING in versions or tags.get("latest") == HOLDING:
        return "holding"
    return None if version in versions else "removed"


def removed(doc: dict, version: str) -> bool:
    return removal(doc, version) is not None
