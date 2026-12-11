"""Small chain helpers shared by the validator and miners (Bittensor 11 SDK)."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Optional

import bittensor as bt
from bittensor.wallet import Wallet

log = logging.getLogger("wardmoth.chain")


def load_wallet(name: str, path: str, hotkey: str = "default") -> Wallet:
    return Wallet(name=name, hotkey=hotkey, path=path)


def execute(sub, intent, signer, what: str, attempts: int = 8):
    """Submit an intent; retry the transient MEV-shield failures seen on fast-block chains."""
    last = None
    for _ in range(attempts):
        try:
            result = sub.execute(intent, signer, shielded=False)
        except bt.ChainError as exc:
            if "NextKey" not in str(exc):
                raise
            last = exc
            time.sleep(1.5)
            continue
        if result.success:
            return result
        code = str(getattr(result.error, "code", ""))
        if "EXPIRED" not in code:
            raise RuntimeError(f"{what} failed: {result.error}")
        last = result.error
        time.sleep(1.5)
    raise RuntimeError(f"{what} failed after retries: {last}")


def tao(balance) -> float:
    """Amount of a Balance in its own unit (TAO on root, alpha on a subnet)."""
    if balance is None:
        return 0.0
    if isinstance(balance, (int, float)):
        return float(balance)
    try:
        return float(balance.tao)
    except Exception:   # v11 raises UnitMismatchError for subnet-alpha balances
        return float(balance.alpha)


@dataclass
class Peer:
    uid: int
    hotkey: str
    coldkey: str
    axon: Optional[str]
    validator_permit: bool
    stake: float


def peers(sub, netuid: int) -> list[Peer]:
    mg = sub.subnets.metagraph(netuid)
    return [Peer(n.uid, n.hotkey, n.coldkey, n.axon, bool(n.validator_permit), tao(n.total_stake))
            for n in mg.neurons]
