"""Check the published prediction ledger yourself, against the chain.

    python -m scripts.verify_ledger                       # the public snapshot
    python -m scripts.verify_ledger --api http://127.0.0.1:8001     # a running validator

It recomputes every hash in the published window, checks each miner's signature on each
answer, checks the validator's signature on the ledger head, and compares what the validator
committed on chain with the published entry of the same number. It trusts nothing from the
website except the bytes it downloads. ``--no-chain`` skips the on-chain part.
"""
from __future__ import annotations

import argparse
import json
import sys

import httpx

from subnet.protocol.ledger import head_message, verify_chain
from subnet.protocol.signing import SignatureError, verify_commitment

SNAPSHOT = "https://ace-coderr.github.io/wardmoth/data/snapshot"
NETUID, NETWORK = 705, "test"


def window(doc: dict) -> tuple[dict[int, str], int]:
    """Verify one run of consecutive entries. Returns {seq: recomputed hash} and the signatures checked."""
    entries = doc["entries"]
    if not entries:
        return {}, 0
    report = verify_chain(entries, expect_prev=entries[0]["prev"], expect_seq=entries[0]["seq"])
    if not report.ok:
        raise ValueError(f"entry {report.bad_seq}: {report.error}")
    return {e["seq"]: e["hash"] for e in entries}, report.predictions_verified


def check(ledger: dict, anchor: dict | None, *, committed=None, say=print) -> list[str]:
    """``committed(hotkey)`` returns the text the validator last committed on chain, or None."""
    bad: list[str] = []
    try:
        hashes, signatures = window(ledger)
        older, more = window(anchor) if anchor else ({}, 0)
    except ValueError as exc:
        return [str(exc)]
    say(f"hash chain: {len(hashes)} published entries recomputed (from #{min(hashes)} to #{max(hashes)}), "
        f"{signatures + more} miner signatures good")
    head = ledger.get("signed_head")
    if not head:
        return ["no signed head published"]
    try:
        verify_commitment(head_message(head["seq"], head["hash"]), head["signature"], head["validator"])
        say(f"signed head: #{head['seq']} signed by validator {head['validator']}")
    except SignatureError as exc:
        bad.append(f"head signature: {exc}")
    if head["seq"] not in hashes:
        bad.append(f"the signed head #{head['seq']} is not among the published entries")
    elif hashes[head["seq"]] != head["hash"]:
        bad.append(f"the signed head #{head['seq']} does not match the published entry")
    if committed is None:
        say("on chain: not checked (--no-chain)")
        return bad
    text = committed(head["validator"])
    parts = (text or "").split()
    if len(parts) != 3 or parts[0] != "wardmoth/1":
        return bad + ["the validator has no ledger commitment on chain"]
    seq, anchored = int(parts[1]), parts[2]
    known = {**older, **hashes}
    if seq not in known:
        say(f"on chain: the latest commitment is #{seq}, outside what this copy publishes; "
            f"wait for the next snapshot, or run with --api")
    elif known[seq] != anchored:
        bad.append(f"the chain commits to a different entry #{seq} than the one published")
    else:
        say(f"on chain: the validator committed #{seq} {anchored[:16]}…, and it matches the published entry")
    return bad


def chain_commitment(hotkey: str) -> str | None:
    import bittensor as bt
    sub = bt.Subtensor(NETWORK)
    permits = [n for n in sub.subnets.metagraph(NETUID).neurons if n.hotkey == hotkey and n.validator_permit]
    if not permits:
        raise SystemExit(f"FAILED: {hotkey} is not a validator on netuid {NETUID}")
    print(f"chain: that hotkey is uid {permits[0].uid}, a validator on testnet netuid {NETUID}")
    found = sub.identity.commitment(NETUID, hotkey)
    return found.data if found else None


def fetch(a) -> tuple[dict, dict | None]:
    c = httpx.Client(timeout=60)
    if not a.api:
        ledger = c.get(f"{a.snapshot}/ledger.json").raise_for_status().json()
        r = c.get(f"{a.snapshot}/anchor.json")
        return ledger, r.json() if r.status_code == 200 else None
    url = a.api.rstrip("/") + "/v1/ledger"
    head = c.get(url, params={"limit": 1}).raise_for_status().json()
    signed = head["signed_head"]["seq"]
    ledger = c.get(url, params={"start": max(0, signed - 199), "limit": 1000}).raise_for_status().json()
    anchored = [x for x in ledger["anchors"] if x["ok"]]
    if not anchored:
        return ledger, None
    seq = max(anchored, key=lambda x: x["at_ns"])["seq"]
    return ledger, c.get(url, params={"start": max(0, seq - 9), "limit": min(seq + 1, 10)}).raise_for_status().json()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", default=SNAPSHOT)
    ap.add_argument("--api", default=None)
    ap.add_argument("--no-chain", action="store_true")
    a = ap.parse_args()
    bad = check(*fetch(a), committed=None if a.no_chain else chain_commitment)
    for b in bad:
        print("FAILED:", b)
    print("ledger verified" if not bad else f"{len(bad)} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
