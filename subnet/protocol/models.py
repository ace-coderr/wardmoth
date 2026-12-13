"""Challenge and prediction messages.

A challenge asks every miner the same question about one package release.
A prediction is a miner's answer: a probability that the release is
malicious, a short evidence list, and a signature over a commitment that
binds the answer to that exact challenge and validator.
"""
from __future__ import annotations

import secrets
import time
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator

from . import PROTOCOL
from .canonical import digest, sha256_hex, to_ppm, canonical_json

Ecosystem = Literal["npm", "PyPI"]

MAX_EVIDENCE = 12
MAX_EVIDENCE_TEXT = 240
MAX_METADATA_BYTES = 16_384


class Release(BaseModel):
    """One published package version, as seen on the registry feed."""
    model_config = ConfigDict(extra="forbid")

    ecosystem: Ecosystem
    name: str = Field(min_length=1, max_length=214)
    version: str = Field(min_length=1, max_length=128)
    published_at: str = Field(description="ISO-8601 UTC publish time reported by the registry")
    tarball_url: Optional[str] = Field(default=None, max_length=2048,
                                       description="registry artifact URL; None for metadata-only replay items")
    tarball_integrity: Optional[str] = Field(default=None, max_length=256,
                                             description="registry integrity string, e.g. sha512-... or sha256:...")
    metadata: dict = Field(default_factory=dict)

    @field_validator("tarball_url")
    @classmethod
    def _https_registry(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not v.startswith("https://"):
            raise ValueError("tarball_url must be https")
        return v

    @field_validator("metadata")
    @classmethod
    def _bounded(cls, v: dict) -> dict:
        if len(canonical_json(_strip_floats(v))) > MAX_METADATA_BYTES:
            raise ValueError("metadata too large")
        return v

    def key(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version}"


def _strip_floats(o):
    if isinstance(o, float):
        return repr(o)
    if isinstance(o, dict):
        return {k: _strip_floats(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_strip_floats(v) for v in o]
    return o


class Sealed(BaseModel):
    """What a synthetic challenge adds: the sealed label and where its artifact is."""
    model_config = ConfigDict(extra="forbid")

    commitment: str = Field(pattern=r"^[0-9a-f]{64}$", description="sha256 over key, label, artifact, template and a salt")
    artifact_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    artifact_port: int = Field(ge=1, le=65535, description="on the validator's own address")


class Challenge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol: Literal["wardmoth/1"] = PROTOCOL
    challenge_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    netuid: int = Field(ge=0)
    validator_hotkey: str = Field(min_length=46, max_length=50)
    release: Release
    stage: int = Field(ge=0, le=8, description="0 = first look at publication; later stages are re-checks")
    issued_at_ns: int
    deadline_ns: int
    nonce: str = Field(pattern=r"^[0-9a-f]{32}$")
    synthetic: Optional[Sealed] = None
    _artifact_base: str = PrivateAttr(default="")    # set by the miner from the caller's address, never sent

    @staticmethod
    def make(*, netuid: int, validator_hotkey: str, release: Release, stage: int,
             window_s: float, now_ns: Optional[int] = None, synthetic: Optional[Sealed] = None) -> "Challenge":
        now_ns = now_ns or time.time_ns()
        nonce = secrets.token_hex(16)
        body = _identity(netuid, validator_hotkey, release.key(), stage, now_ns, nonce, synthetic)
        return Challenge(
            challenge_id=digest(body), netuid=netuid, validator_hotkey=validator_hotkey,
            release=release, stage=stage, issued_at_ns=now_ns,
            deadline_ns=now_ns + int(window_s * 1e9), nonce=nonce, synthetic=synthetic,
        )

    def expected_id(self) -> str:
        return digest(_identity(self.netuid, self.validator_hotkey, self.release.key(), self.stage,
                                self.issued_at_ns, self.nonce, self.synthetic))


def _identity(netuid, validator, release, stage, issued_at_ns, nonce, synthetic: Optional[Sealed]) -> dict:
    """What the challenge id hashes. Miners sign the id, so for a synthetic challenge their
    signatures also fix the label commitment: it cannot be swapped after answers are in."""
    body = {"netuid": netuid, "validator": validator, "release": release, "stage": stage,
            "issued_at_ns": issued_at_ns, "nonce": nonce}
    if synthetic:
        body.update(commitment=synthetic.commitment, artifact_sha256=synthetic.artifact_sha256)
    return body


def sealed_commitment(*, key: str, label: int, artifact_sha256: str, template: str, salt: str) -> str:
    return digest({"key": key, "label": label, "artifact_sha256": artifact_sha256, "template": template, "salt": salt})


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    signal: str = Field(min_length=1, max_length=64)
    detail: str = Field(default="", max_length=MAX_EVIDENCE_TEXT)
    weight: float = Field(default=0.0, ge=-100.0, le=100.0)


class Prediction(BaseModel):
    """A miner's signed answer to one challenge."""
    model_config = ConfigDict(extra="forbid")

    protocol: Literal["wardmoth/1"] = PROTOCOL
    challenge_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    miner_hotkey: str = Field(min_length=46, max_length=50)
    abstain: bool = False
    probability_malicious: float = Field(ge=0.0, le=1.0)
    evidence: list[Evidence] = Field(default_factory=list, max_length=MAX_EVIDENCE)
    model: str = Field(default="", max_length=64)
    signature: str = Field(pattern=r"^0x[0-9a-f]{128}$")

    def evidence_digest(self) -> str:
        return evidence_digest(self.evidence)


def evidence_digest(evidence: list[Evidence]) -> str:
    return digest([{"signal": e.signal, "detail": e.detail, "weight_ppm": int(round(e.weight * 1e6))}
                   for e in evidence])


def commitment_bytes(*, challenge_id: str, miner_hotkey: str, validator_hotkey: str,
                     abstain: bool, probability: float, evidence_sha256: str, model: str) -> bytes:
    """The exact bytes a miner signs: eight lines joined by \\n, no trailing newline."""
    lines = [
        "wardmoth/1/prediction",
        challenge_id,
        miner_hotkey,
        validator_hotkey,
        "1" if abstain else "0",
        str(to_ppm(probability)),
        evidence_sha256,
        sha256_hex(model.encode("utf-8")),
    ]
    return "\n".join(lines).encode("utf-8")
