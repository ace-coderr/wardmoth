"""Download (hostile), unpack into quarantine, extract features. Never executes package code."""
from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from typing import Optional

import httpx

from feeds.download import UnsafeArchive, fetch, fetch_artifact, iter_text_files, unpacked
from feeds.inert import is_inert
from subnet.protocol.models import Release

from . import capability
from .features import BINARY_EXTS, CODE_EXTS, FEATURES, FEATURES_V2, code_features, install_entry_file, vector

log = logging.getLogger("wardmoth.miner")


@dataclass
class Analysis:
    features: dict
    hits: list = field(default_factory=list)
    squat_target: Optional[str] = None
    error: Optional[str] = None
    files: int = 0
    inert: bool = False         # nothing in the archive can run (feeds/inert.py)


def analyse(release: Release, client: Optional[httpx.Client] = None,
            artifact: Optional[tuple[str, str]] = None, detector: str = "v1") -> Analysis:
    """``artifact`` is (url, sha256) for a synthetic challenge, whose bytes are not on a registry."""
    code, hits, err, nfiles, inert = None, [], None, 0, False
    if release.tarball_url or artifact:
        try:
            data = (fetch_artifact(*artifact, client=client) if artifact
                    else fetch(release.tarball_url, release.tarball_integrity, client=client))
            with unpacked(data) as ex:
                nfiles = len(ex.files)
                inert = is_inert(ex, release.metadata)
                if detector == "v2":
                    code, hits = capability.analyse(iter_text_files(ex, capability.SCRIPT_EXTS),
                                                    release.metadata.get("install_scripts") or {})
                    code["c_binaries"] = math.log1p(sum(1 for p in ex.files if p.lower().endswith(BINARY_EXTS)))
                    code["c_log_files"] = math.log1p(len(ex.files))
                else:
                    code, hits = code_features(iter_text_files(ex, CODE_EXTS), ex.files, ex.total_bytes,
                                               install_entry_file(release.metadata))
        except (UnsafeArchive, httpx.HTTPError, OSError, ValueError) as exc:
            err = f"{type(exc).__name__}: {exc}"[:200]
    else:
        err = "no artifact"
    feats, target = vector(release.ecosystem, release.name, release.version, release.published_at,
                           release.metadata, code, FEATURES_V2 if detector == "v2" else FEATURES)
    return Analysis(feats, hits, target, err, nfiles, inert)
