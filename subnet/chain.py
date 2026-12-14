"""Small chain helpers shared by the validator and miners (Bittensor 11 SDK)."""
from __future__ import annotations

import logging
import random
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

import bittensor as bt
from bittensor.result import RpcConnectionError
from bittensor.wallet import Wallet

log = logging.getLogger("wardmoth.chain")

# Public testnet endpoints, in the order they are tried. Only those docs/V11_NOTES.md documents belong
# here, and it documents one: the SDK ships no testnet fallback either.
TESTNET_ENDPOINTS = ("wss://test.finney.opentensor.ai:443",)


class ChainUnreachable(ConnectionError):
    """The chain did not answer lately and it is too soon to ask again."""


class Chain:
    """The chain client of a long-running process.

    Connects on first use and keeps one client. After a failure to reach the chain it waits before the
    next attempt, doubling from ``base_s`` to ``cap_s`` with jitter, and meanwhile fails at once. A
    call the chain answers with an error (a rate limit, say) is not a failure to reach it.
    ``on_change(down_since_ns, up_at_ns)`` is told when an outage starts (``up_at_ns`` None) and ends.
    """

    def __init__(self, endpoint: str, base_s: float = 5.0, cap_s: float = 300.0,
                 on_change: Optional[Callable[[int, Optional[int]], None]] = None, down_since_ns: Optional[int] = None,
                 clock: Callable[[], float] = time.monotonic, rand: Callable[[], float] = random.random):
        named = TESTNET_ENDPOINTS if endpoint == "test" else tuple(x.strip() for x in endpoint.split(",") if x.strip())
        self.endpoints = named
        self.base_s, self.cap_s, self.on_change = base_s, cap_s, on_change
        self.down_since_ns, self.failures, self.retry_at = down_since_ns, 0, 0.0
        self.clock, self.rand = clock, rand
        self._sub = None
        self._lock = threading.Lock()

    def delay_s(self) -> float:
        """Half to all of the step, so processes that lost the chain together do not return together."""
        step = min(self.cap_s, self.base_s * 2 ** min(self.failures - 1, 30))
        return step * (0.5 + 0.5 * self.rand())

    def call(self, fn: Callable):
        """``fn(subtensor)``. Calls run side by side, as they did on the bare client: the lock covers only
        the bookkeeping, so a slow submission never holds up another thread's read."""
        with self._lock:
            started = self.clock()
            wait = self.retry_at - started
            if wait > 0:
                raise ChainUnreachable(f"chain unreachable; next attempt in {wait:.0f} s")
            if self._sub is None:
                first, *rest = self.endpoints
                self._sub = bt.Subtensor(first, fallback_endpoints=rest or None)      # connects on its first call
            sub = self._sub
        try:
            out = fn(sub)
        except (RpcConnectionError, ConnectionError, TimeoutError, OSError):
            with self._lock:
                if self.retry_at <= started:          # calls that failed together count as one failure
                    self.failures += 1
                    self.retry_at = self.clock() + self.delay_s()
                if self.down_since_ns is None:
                    self.down_since_ns = time.time_ns()
                    self._tell(None)
            raise
        with self._lock:
            self.failures, self.retry_at = 0, 0.0
            if self.down_since_ns is not None:
                self._tell(time.time_ns())
                self.down_since_ns = None
        return out

    def _tell(self, up_at_ns: Optional[int]) -> None:
        if self.on_change:
            try:
                self.on_change(self.down_since_ns, up_at_ns)
            except Exception:
                log.exception("could not record the chain outage")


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
