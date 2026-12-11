"""Canonical encodings shared by signing, hashing and verification.

All hashes are sha256 over canonical JSON: sorted keys, no whitespace,
UTF-8, and no floats (probabilities travel as integer parts-per-million),
so any language can reproduce the bytes exactly.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

PPM = 1_000_000


def canonical_json(obj: Any) -> bytes:
    def reject_float(o: Any) -> Any:
        raise TypeError(f"non-canonical value {o!r}")

    def check(o: Any) -> None:
        if isinstance(o, float):
            raise TypeError("floats are not allowed in canonical JSON; use integer ppm")
        if isinstance(o, dict):
            for k, v in o.items():
                if not isinstance(k, str):
                    raise TypeError("keys must be strings")
                check(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                check(v)

    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=reject_float).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(obj: Any) -> str:
    return sha256_hex(canonical_json(obj))


def to_ppm(p: float) -> int:
    if not (0.0 <= p <= 1.0):
        raise ValueError("probability must be in [0, 1]")
    return int(round(p * PPM))


def from_ppm(v: int) -> float:
    return v / PPM
