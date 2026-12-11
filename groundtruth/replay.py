"""Validator-sealed replay sets.

A replay set is a list of historical releases with known labels. Before
any miner sees it, the validator publishes a manifest (items only) and a
commitment ``sha256(canonical({set_id, salt, labels}))``. Labels stay in a
private sealed file until scoring, when the salt and labels are revealed
and anyone can check them against the commitment.

Replay is a benchmark, not an emission source: its labels are already
public somewhere (OSV, registry deletions), so a miner that looks answers
up can ace it. docs/MECHANISM.md explains why only live rounds pay.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from subnet.protocol.canonical import digest
from subnet.protocol.models import Release


@dataclass
class ReplayItem:
    release: Release
    label: int
    label_ns: Optional[int]
    sources: list[str]
    note: str = ""


def _labels(items: list[ReplayItem]) -> dict:
    return {it.release.key(): {"label": it.label, "label_ns": it.label_ns, "sources": it.sources} for it in items}


def seal(set_id: str, items: list[ReplayItem], private_dir: Path, public_dir: Path, mode: str) -> dict:
    salt = secrets.token_hex(32)
    commitment = digest({"set_id": set_id, "salt": salt, "labels": _labels(items)})
    manifest = {
        "set_id": set_id, "mode": mode, "commitment": commitment, "count": len(items),
        "items": sorted((it.release.model_dump() for it in items), key=lambda r: (r["ecosystem"], r["name"], r["version"])),
    }
    private_dir.mkdir(parents=True, exist_ok=True)
    public_dir.mkdir(parents=True, exist_ok=True)
    (private_dir / f"{set_id}.sealed.json").write_text(json.dumps({
        "set_id": set_id, "salt": salt, "commitment": commitment, "mode": mode,
        "items": [{"release": it.release.model_dump(), "label": it.label, "label_ns": it.label_ns,
                   "sources": it.sources, "note": it.note} for it in items]}, indent=1))
    (public_dir / f"{set_id}.manifest.json").write_text(json.dumps(manifest, indent=1))
    return manifest


def load_sealed(path: Path) -> tuple[dict, list[ReplayItem]]:
    d = json.loads(path.read_text())
    items = [ReplayItem(Release(**x["release"]), x["label"], x["label_ns"], x["sources"], x.get("note", ""))
             for x in d["items"]]
    return d, items


def verify_reveal(manifest: dict, salt: str, labels: dict) -> bool:
    return digest({"set_id": manifest["set_id"], "salt": salt, "labels": labels}) == manifest["commitment"]
