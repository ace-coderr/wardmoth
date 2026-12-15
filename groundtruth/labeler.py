"""Turn advisories and registry takedowns into timestamped labels.

A challenged release gets a final label once its maturity window has passed:

* label 1 (malicious) if, within ``publish + maturity``, either
  - an OSV ``MAL-`` advisory covers that exact version (time = advisory ``published``), or
  - npm replaced the package with its ``0.0.1-security`` holding package
    (time = when that holding version was published);
* label 0 (benign) otherwise, timestamped at ``publish + maturity``.

The label timestamp is the moment the answer became public. Only
predictions committed strictly before it can score, which is what stops a
miner from reading the advisory feed and "predicting" afterwards.

Deliberately NOT used as labels: PyPI deletions and npm unpublishes. Both
can be triggered by the package's own author, so a miner who is also the
publisher could manufacture "malicious" labels for answers it already gave.
Only third-party sources (OpenSSF/OSV reviewers, the npm security team)
can create a positive label.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Optional

import httpx

from subnet import traffic

from feeds.registry import NPM_REGISTRY, UA, npm_path
from .osv import AdvisoryStore, parse_ts, to_ns

log = logging.getLogger("wardmoth.labeler")

NS_PER_S = 1_000_000_000
SECURITY_HOLDING = "0.0.1-security"


@dataclass
class Label:
    label: Optional[int]          # 1 malicious, 0 benign, None not yet mature
    label_ns: Optional[int]       # when the answer became public
    sources: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"label": self.label, "label_ns": self.label_ns, "sources": self.sources}


def npm_takedown_ns(name: str, client: Optional[httpx.Client] = None) -> Optional[int]:
    """Time npm security replaced the package with a holding package, if it did."""
    client = client or traffic.client(timeout=20)
    r = client.get(f"{NPM_REGISTRY}/{npm_path(name)}", headers=UA)
    if r.status_code == 404:
        return None
    if r.status_code != 200:       # rate limit or outage: not evidence of anything, ask again later
        raise httpx.HTTPError(f"npm registry answered {r.status_code}")
    doc = r.json()
    versions = doc.get("versions") or {}
    if SECURITY_HOLDING in versions or (doc.get("dist-tags") or {}).get("latest") == SECURITY_HOLDING:
        t = (doc.get("time") or {}).get(SECURITY_HOLDING) or (doc.get("time") or {}).get("modified")
        return to_ns(parse_ts(t)) if t else None
    return None


def decide(*, published_ns: int, now_ns: int, maturity_s: float, advisory_ns: list[int],
           takedown_ns: Optional[int]) -> Label:
    horizon = published_ns + int(maturity_s * NS_PER_S)
    evidence = [(t, f"osv") for t in advisory_ns if t <= horizon]
    if takedown_ns is not None and takedown_ns <= horizon:
        evidence.append((takedown_ns, "npm-security-holding"))
    if evidence:
        t = min(e[0] for e in evidence)
        return Label(1, t, sorted({e[1] for e in evidence}))
    if now_ns >= horizon:
        return Label(0, horizon, ["no-advisory-within-window"])
    return Label(None, None, [])


class Labeler:
    def __init__(self, store: AdvisoryStore, maturity_s: float, client: Optional[httpx.Client] = None):
        self.store = store
        self.maturity_s = maturity_s
        self.client = client or traffic.client(timeout=20)

    def label(self, *, ecosystem: str, name: str, version: str, published_ns: int, now_ns: int) -> Label:
        advs = self.store.lookup(ecosystem, name, version)
        takedown = None
        horizon = published_ns + int(self.maturity_s * NS_PER_S)
        if ecosystem == "npm" and (advs or now_ns >= horizon):
            # Ask npm even when OSV has an advisory: the holding package may have appeared first,
            # and the label's timestamp is the earliest moment the answer was public.
            try:
                takedown = npm_takedown_ns(name, self.client)
            except httpx.HTTPError as exc:
                log.warning("npm takedown check failed for %s: %s", name, exc)
                return Label(None, None, ["registry-check-failed"])
            if takedown is not None and takedown < published_ns:
                takedown = None      # a takedown older than this release is not about this release
        lab = decide(published_ns=published_ns, now_ns=now_ns, maturity_s=self.maturity_s,
                     advisory_ns=[a.published_ns for a in advs], takedown_ns=takedown)
        if lab.label == 1 and advs:
            lab.sources = sorted(set(lab.sources) | {a.id for a in advs})
        return lab
