"""Miner HTTP server: answers signed validator challenges with signed predictions.

The answering logic is a pluggable strategy, so the honest detector and the
adversary miners of attacks/ run on exactly the same transport, auth and
signing code; only what they answer differs.

Only btauth/1-signed requests from allowed validators are answered: hotkeys
holding a validator permit with at least ``--min-validator-stake`` stake (on
a small subnet every neuron holds a permit, so the stake floor is what keeps
other miners from harvesting answers), or an explicit allow-list.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional, Protocol

import bittensor as bt
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from subnet.chain import Chain, ChainUnreachable, execute, load_wallet, peers
from subnet.protocol.models import Challenge, Evidence
from subnet.protocol.signing import sign_prediction
from subnet.protocol.transport import ValidatorGate

log = logging.getLogger("wardmoth.miner")
NS = 1_000_000_000
SAFETY_MS = 400   # answer this long before the deadline


@dataclass
class Decision:
    probability: float = 0.0
    abstain: bool = False
    evidence: list[Evidence] = field(default_factory=list)
    model: str = ""
    hold_s: float = 0.0   # reply this much later (used only by the late-answer attack)


class Strategy(Protocol):
    name: str

    def decide(self, challenge: Challenge, budget_s: float) -> Decision: ...


class AllowList:
    """Validators this miner will answer, refreshed from the metagraph.

    The chain is read on a background thread. Calling this never waits for an RPC, so a slow or
    hung endpoint leaves the last known list in place instead of freezing the request loop.
    """

    def __init__(self, chain: Optional[Chain], netuid: int, min_stake: float, explicit: list[str], every_s: float = 60):
        self.chain, self.netuid, self.min_stake, self.explicit = chain, netuid, min_stake, set(explicit)
        self.every_s = every_s
        self._cache: set[str] = set(explicit)
        if chain is not None:
            threading.Thread(target=self._run, name="allow-list", daemon=True).start()

    def refresh(self) -> None:
        try:
            ok = {p.hotkey for p in self.chain.call(lambda sub: peers(sub, self.netuid))
                  if p.validator_permit and p.stake >= self.min_stake}
            self._cache = ok | self.explicit
        except ChainUnreachable:
            pass                                  # backing off; the failure that started it was logged
        except Exception as exc:
            log.warning("metagraph refresh failed: %s", exc)

    def _run(self) -> None:
        while True:
            self.refresh()
            time.sleep(self.every_s)

    def __call__(self) -> set[str]:
        return self._cache


def build_app(wallet, strategy: Strategy, allowed: Callable[[], set[str]]) -> FastAPI:
    app = FastAPI(title=f"wardmoth miner ({strategy.name})", docs_url=None, redoc_url=None)
    gate = ValidatorGate(wallet.hotkey.ss58_address, allowed)
    stats = {"answered": 0, "abstained": 0, "rejected": 0, "started": time.time()}

    @app.get("/health")
    def health():
        return {"hotkey": wallet.hotkey.ss58_address, "strategy": strategy.name, **stats}

    @app.post("/v1/challenge")
    async def challenge(request: Request, caller: str = Depends(gate)):
        try:
            ch = Challenge.model_validate_json(await request.body())
        except Exception as exc:
            stats["rejected"] += 1
            raise HTTPException(422, f"bad challenge: {exc}"[:300])
        if ch.validator_hotkey != caller or ch.expected_id() != ch.challenge_id:
            stats["rejected"] += 1
            raise HTTPException(400, "challenge not bound to caller")
        if ch.synthetic and request.client:      # only ever the address the signed challenge came from
            ch._artifact_base = f"http://{request.client.host}:{ch.synthetic.artifact_port}"
        budget = (ch.deadline_ns - time.time_ns()) / NS - SAFETY_MS / 1000
        if budget <= 0:
            raise HTTPException(408, "deadline passed")
        try:
            d = await asyncio.wait_for(asyncio.to_thread(strategy.decide, ch, budget), timeout=budget)
        except asyncio.TimeoutError:
            d = Decision(abstain=True, model=strategy.name, evidence=[Evidence(signal="timeout", detail="analysis did not finish in time")])
        except Exception as exc:
            log.exception("strategy failed")
            d = Decision(abstain=True, model=strategy.name, evidence=[Evidence(signal="error", detail=str(exc)[:200])])
        pred = sign_prediction(wallet, challenge_id=ch.challenge_id, validator_hotkey=caller, abstain=d.abstain,
                               probability=0.0 if d.abstain else d.probability, evidence=d.evidence[:12],
                               model=d.model or strategy.name)
        stats["abstained" if d.abstain else "answered"] += 1
        if d.hold_s > 0:
            await asyncio.sleep(d.hold_s)
        return JSONResponse(pred.model_dump())

    return app


def load_strategy(name: str, **kw) -> Strategy:
    if name == "honest":
        from subnet.miner.honest import HonestStrategy
        return HonestStrategy(**kw)
    from attacks import strategies
    return strategies.load(name, **kw)


def main() -> None:
    ap = argparse.ArgumentParser(description="Wardmoth miner")
    ap.add_argument("--wallet-name", required=True)
    ap.add_argument("--wallet-path", default=os.environ.get("WARDMOTH_WALLET_PATH", os.path.expanduser("~/.bittensor/wallets")))
    ap.add_argument("--hotkey", default="default")
    ap.add_argument("--endpoint", default="ws://127.0.0.1:9944")
    ap.add_argument("--netuid", type=int, required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8091)
    ap.add_argument("--external-ip", default=None, help="publish this ip:port on chain with ServeAxon")
    ap.add_argument("--strategy", default="honest")
    ap.add_argument("--strategy-arg", action="append", default=[], help="key=value passed to the strategy")
    ap.add_argument("--min-validator-stake", type=float, default=10.0)
    ap.add_argument("--allow-validator", action="append", default=[])
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    wallet = load_wallet(a.wallet_name, a.wallet_path, a.hotkey)
    chain = Chain(a.endpoint)
    if a.external_ip:
        mine = next((p for p in chain.call(lambda sub: peers(sub, a.netuid)) if p.hotkey == wallet.hotkey.ss58_address), None)
        if mine is None:
            raise SystemExit("hotkey is not registered on this subnet")
        if mine.axon != f"{a.external_ip}:{a.port}":
            chain.call(lambda sub: execute(sub, bt.ServeAxon(a.netuid, a.external_ip, a.port), wallet, "serve axon"))
            log.info("served axon %s:%d", a.external_ip, a.port)
    kw = dict(kv.split("=", 1) for kv in a.strategy_arg)
    strategy = load_strategy(a.strategy, **kw)
    allowed = AllowList(chain, a.netuid, a.min_validator_stake, a.allow_validator)
    app = build_app(wallet, strategy, allowed)
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
