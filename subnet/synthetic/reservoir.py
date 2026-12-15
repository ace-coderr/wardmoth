"""Source releases for chimera variants, drawn from anywhere in the registry's history.

A release from the recent feed is one every miner watching the feed has already seen. Instead,
a random point of the change feed is read and each package there taken at its latest version,
which mostly has not changed for months. Indexing those means indexing the registry.
"""
from __future__ import annotations

import logging
import random
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx

from subnet import traffic

from feeds.registry import NpmFeed
from groundtruth.labeler import SECURITY_HOLDING
from groundtruth.osv import query_api
from subnet.protocol.models import Release
from subnet.synthetic.build import MAX_FILES, suitable_base

log = logging.getLogger("wardmoth.synthetic")
MIN_AGE = timedelta(days=90)       # long out of the recent feed, and long enough for an advisory
PAGE = 40


def established(rel: Release, now: datetime) -> bool:
    try:
        published = datetime.fromisoformat(rel.published_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    return suitable_base(rel) and rel.version != SECURITY_HOLDING and now - published >= MIN_AGE


def small_enough(manifest: Optional[dict]) -> bool:
    """From the 2 kB manifest of the latest version: could this be a source release? Most are not, and the
    whole package document, which is far larger, is then never fetched."""
    dist = (manifest or {}).get("dist") or {}
    return bool(dist.get("tarball")) and (dist.get("fileCount") or 0) <= MAX_FILES and 0 < (dist.get("unpackedSize") or 0) <= 600 * 1024


def sample(n: int, client: Optional[httpx.Client] = None, rnd: Optional[random.Random] = None,
           attempts: Optional[int] = None) -> list[Release]:
    """Up to ``n`` established releases with no malicious-package advisory."""
    client = client or traffic.client("synthetic", follow_redirects=False)
    rnd = rnd or random.SystemRandom()
    feed = NpmFeed(client=client, workers=12)
    feed.screen = lambda name: small_enough(feed.manifest(name))
    head = feed.head_seq()
    now = datetime.now(timezone.utc)
    out: list[Release] = []
    names: set[str] = set()
    for _ in range(attempts or 20 + n // 4):
        if len(out) >= n:
            break
        try:
            feed.since = rnd.randrange(1, max(2, head - 100_000))
            found = {rel.name: rel for rel in feed.poll(limit=PAGE) if rel.name not in names and established(rel, now)}
            with ThreadPoolExecutor(8) as threads:       # one advisory lookup each is the slow part
                flagged = list(threads.map(lambda r: query_api(r.ecosystem, r.name, r.version, client), found.values()))
            for rel, advisories in zip(found.values(), flagged):
                if len(out) < n and not advisories:
                    names.add(rel.name)
                    out.append(rel)
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            log.debug("sampling the registry: %s", exc)
    return out
