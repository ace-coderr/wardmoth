"""Provision a Wardmoth subnet on a local subtensor chain.

Creates throwaway localnet wallets (no password, sr25519), funds them from the
public //Alice dev account, registers and starts a subnet, registers one
validator and five miners, stakes the validator, and writes the result to
$WARDMOTH_HOME/localnet-state.json.

Safe to re-run: existing wallets, the recorded subnet and existing
registrations are reused. Refuses to talk to anything but a local endpoint.

Mnemonics are never printed or logged; keys live only in the wallet folder.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

import bittensor as bt
from bittensor import wallets as W
from bittensor.keyfiles import Keypair
from bittensor.wallet import Wallet

HOME = Path(os.environ.get("WARDMOTH_HOME", Path.home() / ".wardmoth"))
WALLET_PATH = os.environ.get("LOCALNET_WALLET_PATH", str(HOME / "wallets" / "localnet"))
STATE_FILE = HOME / "localnet-state.json"
ENDPOINT = os.environ.get("LOCALNET_ENDPOINT", "ws://127.0.0.1:9944")

OWNER = "wm-owner"
VALIDATOR = "wm-validator"
MINERS = [f"wm-miner-{i}" for i in range(1, int(os.environ.get("WARDMOTH_MINERS", "5")) + 1)]
FUNDING = {OWNER: 3000, VALIDATOR: 500, **{m: 50 for m in MINERS}}
VALIDATOR_STAKE_TAO = 100


def log(msg: str) -> None:
    print(f"[bootstrap] {msg}", flush=True)


def ensure_wallet(name: str) -> Wallet:
    w = Wallet(name=name, hotkey="default", path=WALLET_PATH)
    if Path(w.coldkeypub_file.path).exists() and Path(w.hotkey_file.path).exists():
        return w
    Path(WALLET_PATH).mkdir(parents=True, exist_ok=True)
    os.chmod(WALLET_PATH, 0o700)
    w = W.create(
        name=name, hotkey="default", path=WALLET_PATH, use_password=False,
        coldkey_crypto_type=W.CRYPTO_SR25519, on_mnemonic=lambda kind, m: None,
    )
    log(f"created wallet {name}: coldkey {w.coldkeypub.ss58_address}")
    return w


def backoff(attempt: int) -> float:
    """Seconds to wait after a failed attempt (counted from 0): 1.5, 2.4, 3.8, 6, 10, 16, then 20."""
    return min(1.5 * 1.6 ** attempt, 20.0)


def wait_for_node(sub, limit: float = 180, sleep=time.sleep) -> None:
    """Return once the node answers and has produced a new block; give up after ``limit`` seconds."""
    first, waited, attempt = None, 0.0, 0
    while True:
        try:
            block = sub.block
            if first is None:
                first = block
            elif block > first:
                return
        except Exception as exc:  # noqa: BLE001 - whatever the connection raises, the answer is to ask again
            log(f"node not answering yet ({type(exc).__name__})")
        if waited >= limit:
            raise SystemExit(f"the node produced no new block in {limit:.0f} s")
        pause = 0.5 if first is not None and attempt < 10 else backoff(attempt)
        sleep(pause)
        waited, attempt = waited + pause, attempt + 1


def run(sub, intent, signer, what: str, attempts: int = 20, done=None, sleep=time.sleep):
    """Submit an intent, retrying transient failures patiently.

    v11 always routes burned registration through MEV Shield (the SDK refuses
    an unshielded raw call), and the runtime lets a shielded call live for 8
    blocks only: 2 seconds with 0.25 s fast blocks. On a busy machine that
    window is missed again and again for a while, and the next shield key can
    be momentarily unavailable. So each retry waits longer than the one before
    (about five minutes in all for 20 attempts), and only starts once the node
    answers with a new block. ``done`` says whether the step has taken effect
    after all, so that a lost reply does not submit it twice.
    """
    result = None
    for i in range(attempts):
        wait_for_node(sub, sleep=sleep)
        if i and done and done():
            log(f"{what}: it had gone through")
            return result
        try:
            result = sub.execute(intent, signer, shielded=False)
        except Exception as exc:  # noqa: BLE001
            transient = isinstance(exc, (OSError, TimeoutError)) or type(exc).__module__.startswith("bittensor._transport")
            if not transient and not (isinstance(exc, bt.ChainError) and "NextKey" in str(exc)):
                raise
            log(f"{what}: {type(exc).__name__}, retry {i + 1}/{attempts}")
            sleep(backoff(i))
            continue
        code = str(getattr(result.error, "code", "")) if not result.success else ""
        if result.success or "EXPIRED" not in code.upper():
            return must(result, what)
        log(f"{what}: shielded inner call expired, retry {i + 1}/{attempts}")
        sleep(backoff(i))
    if done and done():
        return result
    if result is None:
        raise SystemExit(f"{what} failed: the node or its shield key never became available")
    return must(result, what)


def must(result, what: str):
    if not result.success:
        err = result.error
        raise SystemExit(f"{what} failed: {getattr(err, 'code', '?')} {getattr(err, 'name', '')} {result.message} {getattr(err, 'remediation', '')}")
    return result


def genesis_hash_of(endpoint: str) -> str:
    """Genesis hash via plain JSON-RPC (needs no historical state)."""
    url = endpoint.replace("ws://", "http://", 1)
    body = json.dumps({"id": 1, "jsonrpc": "2.0", "method": "chain_getBlockHash", "params": [0]}).encode()
    req = urllib.request.Request(url, data=body, headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)["result"]


def load_state() -> dict:
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text())
    return {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fresh-subnet", action="store_true", help="ignore the recorded netuid and register a new subnet")
    args = ap.parse_args()

    allowed = ("127.0.0.1", "localhost", *filter(None, os.environ.get("LOCALNET_HOSTS", "").split(",")))
    if not ENDPOINT.startswith(tuple(f"ws://{h}" for h in allowed)):
        raise SystemExit("refusing: bootstrap_localnet only talks to a local chain "
                         "(LOCALNET_HOSTS names more hosts, such as the chain container of the compose file)")

    for attempt in range(12):
        try:
            sub = bt.Subtensor(ENDPOINT)
            break
        except Exception as exc:  # noqa: BLE001 - the node may still be starting
            if attempt == 11:
                raise
            log(f"cannot connect yet ({type(exc).__name__}), trying again")
            time.sleep(backoff(attempt))
    wait_for_node(sub)
    log(f"connected to {ENDPOINT}, block {sub.block}, fast blocks={sub.is_fast_blocks()}")
    genesis_hash = genesis_hash_of(ENDPOINT)

    wallets = {name: ensure_wallet(name) for name in [OWNER, VALIDATOR, *MINERS]}
    alice = Keypair.create_from_uri("//Alice")

    for name, amount in FUNDING.items():
        ck = wallets[name].coldkeypub.ss58_address
        bal = sub.balances.get(ck)
        if bal.tao < amount / 2:
            run(sub, bt.Transfer(dest_ss58=ck, amount_tao=amount), alice, f"fund {name}")
            log(f"funded {name} with τ{amount}")

    state = load_state()
    netuid = None
    if not args.fresh_subnet and state.get("genesis") == str(genesis_hash):
        netuid = state.get("netuid")
        if netuid is not None and netuid not in [s.netuid for s in sub.subnets.all()]:
            netuid = None
    owner = wallets[OWNER]
    owner_ck = owner.coldkeypub.ss58_address
    if netuid is None and not args.fresh_subnet:
        # Adopt a subnet this owner already created (e.g. a run that stopped early).
        owned = [s.netuid for s in sub.subnets.all()
                 if s.netuid != 0 and str(sub.query(bt.storage.SubtensorModule.SubnetOwner, [s.netuid])) == owner_ck]
        if owned:
            netuid = max(owned)
            log(f"reusing subnet {netuid} already owned by {OWNER}")
    if netuid is None:
        cost = sub.subnets.subnet_registration_cost()
        bal = sub.balances.get(owner_ck)
        if bal.tao < cost.tao + 100:
            run(sub, bt.Transfer(dest_ss58=owner_ck, amount_tao=round(cost.tao + 200)), alice, "top up owner")
        log(f"registering subnet (cost {sub.subnets.subnet_registration_cost()})")
        res = run(sub, bt.RegisterSubnet(), owner, "register subnet")
        data = res.data if isinstance(res.data, dict) else {}
        netuid = data.get("netuid") if data else getattr(res, "netuid", None)
        if netuid is None:
            raise SystemExit(f"could not read netuid from result: {res.data!r}")
        log(f"subnet registered: netuid {netuid}")
        STATE_FILE.write_text(json.dumps({"endpoint": ENDPOINT, "genesis": str(genesis_hash), "netuid": netuid}, indent=2))
        # start_call is only allowed after the chain's activation delay
        for attempt in range(60):
            r = sub.execute(bt.StartCall(netuid=netuid), owner, shielded=False)
            if r.success:
                log("start_call ok: emissions active")
                break
            time.sleep(2)
        else:
            raise SystemExit(f"start_call kept failing: {r.error}")

    for name in [VALIDATOR, *MINERS]:
        hk = wallets[name].hotkey.ss58_address
        if sub.neurons.uid(hotkey_ss58=hk, netuid=netuid) is None:
            run(sub, bt.BurnedRegister(netuid=netuid), wallets[name], f"register {name}",
                done=lambda: sub.neurons.uid(hotkey_ss58=hk, netuid=netuid) is not None)
            log(f"registered {name} on netuid {netuid}")

    vhk = wallets[VALIDATOR].hotkey.ss58_address
    have = sub.staking.get(wallets[VALIDATOR].coldkeypub.ss58_address, vhk, netuid)
    if have.amount <= 0:
        run(sub, bt.AddStake(hotkey_ss58=vhk, netuid=netuid, amount_tao=VALIDATOR_STAKE_TAO,
                             slippage_protection=False), wallets[VALIDATOR], "stake validator")
        log(f"staked τ{VALIDATOR_STAKE_TAO} on validator")

    mg = sub.subnets.metagraph(netuid)
    neurons = []
    for n in mg:
        role = next((k for k, w in wallets.items() if w.hotkey.ss58_address == n.hotkey), "external")
        neurons.append({"uid": n.uid, "role": role, "hotkey": n.hotkey, "coldkey": n.coldkey,
                        "total_stake": str(n.total_stake), "validator_permit": bool(getattr(n, "validator_permit", False))})
    state = {"endpoint": ENDPOINT, "genesis": str(genesis_hash), "netuid": netuid,
             "wallet_path": WALLET_PATH, "neurons": neurons, "updated_block": sub.block}
    STATE_FILE.write_text(json.dumps(state, indent=2))
    log(f"netuid {netuid} has {len(neurons)} neurons:")
    for n in neurons:
        log(f"  uid {n['uid']:>2} {n['role']:<13} {n['hotkey']} stake {n['total_stake']} permit={n['validator_permit']}")
    log(f"state written to {STATE_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
