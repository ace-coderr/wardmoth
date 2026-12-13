"""Download (hostile), unpack into quarantine, extract features. Never executes package code."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Optional

import httpx

from feeds.download import UnsafeArchive, fetch, fetch_artifact, iter_text_files, unpacked
from subnet.protocol.models import Release

from .features import CODE_EXTS, code_features, install_entry_file, vector

log = logging.getLogger("wardmoth.miner")


@dataclass
class Analysis:
    features: dict
    hits: list = field(default_factory=list)
    squat_target: Optional[str] = None
    error: Optional[str] = None
    files: int = 0


def analyse(release: Release, client: Optional[httpx.Client] = None,
            artifact: Optional[tuple[str, str]] = None) -> Analysis:
    """``artifact`` is (url, sha256) for a synthetic challenge, whose bytes are not on a registry."""
    code, hits, err, nfiles = None, [], None, 0
    if release.tarball_url or artifact:
        try:
            data = (fetch_artifact(*artifact, client=client) if artifact
                    else fetch(release.tarball_url, release.tarball_integrity, client=client))
            with unpacked(data) as ex:
                nfiles = len(ex.files)
                code, hits = code_features(iter_text_files(ex, CODE_EXTS), ex.files, ex.total_bytes,
                                           install_entry_file(release.metadata))
        except (UnsafeArchive, httpx.HTTPError, OSError, ValueError) as exc:
            err = f"{type(exc).__name__}: {exc}"[:200]
    else:
        err = "no artifact"
    feats, target = vector(release.ecosystem, release.name, release.version, release.published_at,
                           release.metadata, code)
    return Analysis(feats, hits, target, err, nfiles)
