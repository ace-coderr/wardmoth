"""Create and populate the Wardmoth subnet (testnet; also runs against the local chain).

Resumable and idempotent. Steps:
  1. wallets: owner, validator and miners are created through the Python API with no
     password; mnemonics are never printed or stored anywhere but the wallet folder;
  2. subnet: RegisterSubnet from the owner coldkey, then StartCall;
  3. neurons: BurnedRegister the validator and each miner, one at a time, each only once the
     burn price has decayed to --max-burn (the price rises 26% per registration and halves
     every 360 blocks, so waiting is much cheaper than registering back to back);
  4. validator stake: AddStake from the validator coldkey.
Each wallet is funded from the owner coldkey just before it needs to pay, with a small margin.

    python scripts/provision_subnet.py --network test --owner wardmoth-owner --miners 5 --max-burn 0.7 --stake 2

Refuses any endpoint that is not testnet or local. Never reuse these wallets on mainnet.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import bittensor as bt
from bittensor import wallets as W
from bittensor.wallet import Wallet

from subnet.chain import execute, tao

HOME = Path(os.environ.get("WARDMOTH_HOME", Path.home() / ".wardmoth"))
ENDPOINTS = {"test": "test", "local": "ws://127.0.0.1:9944"}


def log(msg: str) -> None:
    print(time.strftime("%H:%M:%S"), f"[provision] {msg}", flush=True)


def ensure_wallet(name: str, path: str) -> Wallet:
    w = Wallet(name=name, hotkey="default", path=path)
    if Path(w.coldkeypub_file.path).exists() and Path(w.hotkey_file.path).exists():
        return w
    Path(path).mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    w = W.create(name=name, hotkey="default", path=path, use_password=False,
                 coldkey_crypto_type=W.CRYPTO_SR25519, on_mnemonic=lambda kind, m: None)
    log(f"created wallet {name}: coldkey {w.coldkeypub.ss58_address}")
    return w


def connect(endpoint: str, attempts: int = 8):
    """The public testnet endpoint sometimes misses the first WebSocket handshake."""
    for i in range(attempts):
        try:
            sub = bt.Subtensor(endpoint)
            sub.block  # force the connection now
            return sub
        except Exception as exc:
            log(f"connect attempt {i + 1}/{attempts} failed: {str(exc)[:80]}")
            time.sleep(5 * (i + 1))
    raise SystemExit("could not reach the chain")


def wait_for_price(sub, netuid: int, max_burn: float, poll_s: float) -> float:
    while True:
        price = tao(sub.subnets.burn(netuid))
        if price <= max_burn:
            return price
        log(f"burn price τ{price:.4f} > τ{max_burn}; waiting")
        time.sleep(poll_s)


def holdings(sub, netuid, wallets, validator_hotkey) -> float:
    """Everything we own in test TAO: free balances of every wallet plus the validator's stake."""
    total = sum(tao(sub.balances.get(w.coldkeypub.ss58_address)) for w in wallets)
    if netuid is not None and validator_hotkey:
        try:
            total += tao(sub.staking.get(wallets[1].coldkeypub.ss58_address, validator_hotkey, netuid).amount)
        except Exception:
            pass
    return total


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", choices=list(ENDPOINTS), required=True)
    ap.add_argument("--owner", default="wardmoth-owner")
    ap.add_argument("--validator", default="wardmoth-validator")
    ap.add_argument("--miner-prefix", default="wardmoth-miner")
    ap.add_argument("--miners", type=int, default=5)
    ap.add_argument("--wallet-path", default=os.path.expanduser("~/.bittensor/wallets"))
    ap.add_argument("--max-burn", type=float, default=0.7, help="register only when the burn price is at or below this (TAO)")
    ap.add_argument("--poll", type=float, default=60.0)
    ap.add_argument("--stake", type=float, default=2.0, help="TAO the validator stakes on itself")
    ap.add_argument("--fee-margin", type=float, default=0.05)
    ap.add_argument("--netuid", type=int, default=None, help="use an existing subnet instead of creating one")
    ap.add_argument("--state", default=None)
    ap.add_argument("--dry-run", action="store_true", help="print the plan and balances, change nothing")
    a = ap.parse_args()

    state_path = Path(a.state) if a.state else HOME / f"{a.network}-state.json"
    sub = connect(ENDPOINTS[a.network])
    log(f"connected to {a.network}, block {sub.block}")
    owner = ensure_wallet(a.owner, a.wallet_path)
    validator = ensure_wallet(a.validator, a.wallet_path)
    miners = [ensure_wallet(f"{a.miner_prefix}-{i}", a.wallet_path) for i in range(1, a.miners + 1)]
    owner_ck = owner.coldkeypub.ss58_address
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    netuid = a.netuid if a.netuid is not None else state.get("netuid")
    all_wallets = [owner, validator, *miners]
    cost = tao(sub.subnets.subnet_registration_cost())
    if "holdings_before" not in state and not a.dry_run:
        state["holdings_before"] = holdings(sub, netuid, all_wallets, validator.hotkey.ss58_address)
        state_path.write_text(json.dumps(state, indent=2))
    log(f"owner coldkey {owner_ck} balance τ{tao(sub.balances.get(owner_ck)):.4f}; subnet creation costs τ{cost:.4f}")
    if a.dry_run:
        import math
        n = a.miners + 1
        est = n * a.max_burn
        # first registration waits for the starting price (1.0) to decay to max-burn; each later one
        # waits for the x1.26 jump to decay again: log2(1.26) half-lives (a half-life is 360 blocks)
        half_life_min = 360 * 12 / 60
        wait_min = half_life_min * (math.log2(max(1.0, 1 / a.max_burn)) + (n - 1) * math.log2(1.26))
        log(f"plan: create subnet (τ{cost}), register {n} neurons at <= τ{a.max_burn} each (about τ{est:.2f}, "
            f"roughly {wait_min / 60:.1f} h of waiting), stake τ{a.stake} on the validator; "
            f"subtotal τ{cost + est + a.stake:.2f} before fees")
        return 0

    if netuid is None or netuid not in [s.netuid for s in sub.subnets.all()]:
        log("registering subnet")
        res = execute(sub, bt.RegisterSubnet(), owner, "register subnet")
        data = res.data if isinstance(res.data, dict) else {}
        netuid = data.get("netuid") or getattr(res, "netuid", None)
        if netuid is None:
            raise SystemExit(f"could not read netuid from the result: {res.data!r}")
        state.update({"network": a.network, "netuid": netuid, "created_at": time.time()})
        state_path.write_text(json.dumps(state, indent=2))
        log(f"subnet created: netuid {netuid}")
    if not state.get("started"):
        for _ in range(120):
            r = sub.execute(bt.StartCall(netuid=netuid), owner, shielded=False)
            if r.success:
                state["started"] = True
                state_path.write_text(json.dumps(state, indent=2))
                log("start_call ok: emissions active")
                break
            time.sleep(10)
        else:
            raise SystemExit(f"start_call kept failing: {r.error}")

    for role, w in [("validator", validator), *[(f"miner-{i}", m) for i, m in enumerate(miners, 1)]]:
        hk = w.hotkey.ss58_address
        if sub.neurons.uid(hotkey_ss58=hk, netuid=netuid) is not None:
            continue
        price = wait_for_price(sub, netuid, a.max_burn, a.poll)
        ck = w.coldkeypub.ss58_address
        need = price * 1.3 + a.fee_margin
        if tao(sub.balances.get(ck)) < need:
            execute(sub, bt.Transfer(dest_ss58=ck, amount_tao=round(need, 4)), owner, f"fund {role}")
        execute(sub, bt.BurnedRegister(netuid=netuid, max_burn_tao=price * 1.3 + 0.01), w, f"register {role}", attempts=20)
        log(f"registered {role} at about τ{price:.4f}")
        state.setdefault("registered", {})[role] = {"hotkey": hk, "coldkey": ck, "price_tao": price, "at": time.time()}
        state_path.write_text(json.dumps(state, indent=2))

    vhk = validator.hotkey.ss58_address
    have = sub.staking.get(validator.coldkeypub.ss58_address, vhk, netuid)
    if a.stake > 0 and have.amount <= 0:
        vck = validator.coldkeypub.ss58_address
        if tao(sub.balances.get(vck)) < a.stake + a.fee_margin:
            execute(sub, bt.Transfer(dest_ss58=vck, amount_tao=round(a.stake + a.fee_margin, 4)), owner, "fund validator stake")
        execute(sub, bt.AddStake(hotkey_ss58=vhk, netuid=netuid, amount_tao=a.stake, slippage_protection=False),
                validator, "stake validator")
        log(f"staked τ{a.stake} on the validator")
    mg = sub.subnets.metagraph(netuid)
    state["neurons"] = [{"uid": n.uid, "hotkey": n.hotkey, "coldkey": n.coldkey, "permit": bool(n.validator_permit)} for n in mg.neurons]
    state_path.write_text(json.dumps(state, indent=2))
    log(f"netuid {netuid}: {len(state['neurons'])} neurons. Record the netuid in README.md.")
    now = holdings(sub, netuid, all_wallets, vhk)
    before = state.get("holdings_before")
    burns = sum(v.get("price_tao", 0.0) for v in state.get("registered", {}).values())
    spent = None if before is None else before - now
    state["spend"] = {"held_before_tao": before, "held_now_tao": now, "total_spent_tao": spent,
                      "neuron_burns_tao_at_quoted_price": burns, "stake_tao_kept_as_stake": a.stake}
    state_path.write_text(json.dumps(state, indent=2))
    log("SPEND REPORT (test TAO): held before τ%s, now τ%.4f, spent τ%s; neuron burns at quoted prices τ%.4f; "
        "τ%.2f of the validator stake is still held as stake and counted in the 'now' figure"
        % ("n/a" if before is None else f"{before:.4f}", now, "n/a" if spent is None else f"{spent:.4f}", burns, a.stake))
    return 0


if __name__ == "__main__":
    sys.exit(main())
