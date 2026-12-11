"""Sign and verify prediction commitments with sr25519 hotkeys."""
from __future__ import annotations

from typing import Any

from bittensor import sp_core

from .canonical import from_ppm, to_ppm
from .models import Evidence, Prediction, commitment_bytes, evidence_digest


class SignatureError(ValueError):
    pass


def _keypair(signer: Any):
    """Accept a Wallet (uses its hotkey) or a raw Keypair."""
    return getattr(signer, "hotkey", signer)


def sign_prediction(signer: Any, *, challenge_id: str, validator_hotkey: str, abstain: bool,
                    probability: float, evidence: list[Evidence], model: str) -> Prediction:
    kp = _keypair(signer)
    probability = from_ppm(to_ppm(probability))  # quantise once so signer and verifier agree
    msg = commitment_bytes(
        challenge_id=challenge_id, miner_hotkey=kp.ss58_address, validator_hotkey=validator_hotkey,
        abstain=abstain, probability=probability, evidence_sha256=evidence_digest(evidence), model=model,
    )
    sig = kp.sign(msg)
    return Prediction(
        challenge_id=challenge_id, miner_hotkey=kp.ss58_address, abstain=abstain,
        probability_malicious=probability, evidence=evidence, model=model,
        signature="0x" + bytes(sig).hex(),
    )


def verify_prediction(pred: Prediction, *, validator_hotkey: str) -> None:
    msg = commitment_bytes(
        challenge_id=pred.challenge_id, miner_hotkey=pred.miner_hotkey, validator_hotkey=validator_hotkey,
        abstain=pred.abstain, probability=pred.probability_malicious,
        evidence_sha256=pred.evidence_digest(), model=pred.model,
    )
    verify_commitment(msg, pred.signature, pred.miner_hotkey)


def verify_commitment(message: bytes, signature_hex: str, ss58: str) -> None:
    try:
        sig = bytes.fromhex(signature_hex.removeprefix("0x"))
        ok = sp_core.verify(message, sig, ss58, sp_core.CRYPTO_SR25519)
    except Exception as exc:  # malformed address or signature bytes
        raise SignatureError(f"unverifiable signature: {exc}") from exc
    if not ok:
        raise SignatureError("bad prediction signature")
