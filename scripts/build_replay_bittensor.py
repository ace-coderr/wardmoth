"""Build the sealed Bittensor-ecosystem replay set (metadata-only).

Malicious: every Bittensor-themed PyPI advisory in the OpenSSF
malicious-packages data we could verify (MAL IDs below, fetched live
from the OSV export). Their artifacts were deleted by PyPI, so the set is
metadata-only: miners get ecosystem, name and version, and no item
(malicious or benign) gets a tarball URL or publish time, so artifact
availability cannot leak the label.

Benign: genuine releases of the core Bittensor packages published in the
same period (Sep 2025 - Jul 2026).

Writes the public manifest to docs/replay/ and the sealed labels to
$WARDMOTH_HOME/replay/ (never committed).
"""
from __future__ import annotations

import os
from pathlib import Path

import httpx

from groundtruth.osv import OSV_BUCKET, parse_advisory, parse_ts, to_ns
from groundtruth.replay import ReplayItem, seal
from subnet.protocol.models import Release

MAL_IDS = ["MAL-2025-47748", "MAL-2026-53", "MAL-2026-54", "MAL-2026-99", "MAL-2026-162", "MAL-2026-3402",
           "MAL-2026-5292", "MAL-2026-5311", "MAL-2026-5312", "MAL-2026-5330", "MAL-2026-5331",
           "MAL-2026-5457", "MAL-2026-5489", "MAL-2026-5680"]
BENIGN_PROJECTS = ["bittensor", "bittensor-cli", "bittensor-wallet", "async-substrate-interface",
                   "bittensor-commit-reveal", "bittensor-drand"]
START, END = parse_ts("2025-09-01T00:00:00Z"), parse_ts("2026-07-31T23:59:59Z")


def main() -> None:
    c = httpx.Client(timeout=30)
    items: list[ReplayItem] = []
    for mid in MAL_IDS:
        r = c.get(f"{OSV_BUCKET}/PyPI/{mid}.json")
        r.raise_for_status()
        for a in parse_advisory(r.json()):
            for v in (a.versions or []):
                items.append(ReplayItem(Release(ecosystem="PyPI", name=a.name, version=v, published_at=""),
                                        1, a.published_ns, [a.id], a.summary))
    for proj in BENIGN_PROJECTS:
        d = c.get(f"https://pypi.org/pypi/{proj}/json").json()
        for ver, files in d.get("releases", {}).items():
            if not files or any(f.get("yanked") for f in files):
                continue
            t = parse_ts(files[0]["upload_time_iso_8601"])
            if START <= t <= END:
                items.append(ReplayItem(Release(ecosystem="PyPI", name=proj, version=ver, published_at=""),
                                        0, None, ["genuine-release"]))
    home = Path(os.environ.get("WARDMOTH_HOME", Path.home() / ".wardmoth"))
    repo = Path(__file__).resolve().parents[1]
    m = seal("bittensor-2025-2026", items, home / "replay", repo / "docs" / "replay", mode="metadata-only")
    pos = sum(it.label for it in items)
    print(f"sealed {m['count']} items ({pos} malicious, {m['count'] - pos} benign); commitment {m['commitment']}")


if __name__ == "__main__":
    main()
