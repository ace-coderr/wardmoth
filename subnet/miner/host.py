"""Run several miner hotkeys in one process, to fit a laptop.

Each hotkey keeps its own port, axon, signature and strategy: a validator cannot tell this
from separate processes. What they share is the Python interpreter, the chain connection, the
list of allowed validators and, between the honest miner and its twin, one detector with one
analysis cache.

    python -m subnet.miner.host --endpoint test --netuid 705 --external-ip 172.31.0.2 \
      --miner wardmoth-miner-1:honest:8201 --miner wardmoth-miner-6:twin:8206 ...
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os

import bittensor as bt
import uvicorn

from subnet.chain import Chain, execute, load_wallet, peers

from .server import AllowList, build_app, load_strategy

log = logging.getLogger("wardmoth.miner")


def parse(spec: str) -> tuple[str, str, int]:
    wallet, strategy, port = spec.split(":")
    return wallet, strategy, int(port)


def strategies_for(roster: list[tuple[str, str, int]], wallets: dict, api: str) -> dict:
    """One strategy object per wallet; the twin borrows the honest miner's detector."""
    built: dict = {}
    honest = None
    victim = None
    for name, kind, _ in sorted(roster, key=lambda r: r[1] != "honest"):      # honest first
        kw: dict = {}
        if kind == "twin" and honest is not None:
            kw["inner"] = honest
        if kind == "leech":
            kw["api"] = api
            if victim:
                kw["victim"] = victim
        built[name] = load_strategy(kind, **kw)
        if kind == "honest":
            honest, victim = built[name], wallets[name].hotkey.ss58_address
    return built


async def serve(servers: list[uvicorn.Server]) -> None:
    await asyncio.gather(*(s.serve() for s in servers))


def main() -> None:
    ap = argparse.ArgumentParser(description="Several Wardmoth miners in one process")
    ap.add_argument("--miner", action="append", required=True, help="wallet:strategy:port")
    ap.add_argument("--wallet-path", default=os.path.expanduser("~/.bittensor/wallets"))
    ap.add_argument("--endpoint", default="ws://127.0.0.1:9944")
    ap.add_argument("--netuid", type=int, required=True)
    ap.add_argument("--external-ip", required=True)
    ap.add_argument("--api", default="http://127.0.0.1:8000", help="public API the copier reads")
    ap.add_argument("--min-validator-stake", type=float, default=10.0)
    ap.add_argument("--allow-validator", action="append", default=[])
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    roster = [parse(s) for s in a.miner]
    wallets = {name: load_wallet(name, a.wallet_path) for name, _, _ in roster}
    built = strategies_for(roster, wallets, a.api)
    chain = Chain(a.endpoint)
    try:
        known = {p.hotkey: p for p in chain.call(lambda sub: peers(sub, a.netuid))}
    except Exception as exc:
        if not a.allow_validator:
            raise
        known = None                 # serve the validators named on the command line until the chain answers
        log.warning("chain unreachable (%s): serving the validators named on the command line", exc)
    allowed = AllowList(chain, a.netuid, a.min_validator_stake, a.allow_validator)
    servers = []
    for name, kind, port in roster:
        wallet = wallets[name]
        mine = None if known is None else known.get(wallet.hotkey.ss58_address)
        if known is not None and mine is None:
            raise SystemExit(f"{name}: hotkey is not registered on this subnet")
        if mine is not None and mine.axon != f"{a.external_ip}:{port}":
            try:
                chain.call(lambda sub: execute(sub, bt.ServeAxon(a.netuid, a.external_ip, port), wallet, "serve axon"))
                log.info("%s served axon %s:%d", name, a.external_ip, port)
            except Exception as exc:          # rate limited or a dropped connection: serve anyway
                log.warning("%s could not publish its axon: %s", name, exc)
        app = build_app(wallet, built[name], allowed)
        servers.append(uvicorn.Server(uvicorn.Config(app, host=a.external_ip, port=port, log_level="warning")))
        log.info("%s (%s) listening on %d", name, kind, port)
    asyncio.run(serve(servers))


if __name__ == "__main__":
    main()
