"""Wardmoth MCP server (stdio and streamable HTTP).

Tools
  check_package       ask the network about one release (queues an on-demand check if unseen)
  explain_risk        why the network thinks a release is risky, from miners' own evidence
  recent_alerts       the latest releases the network rates as likely malicious
  verify_commitment   independently verify one miner answer against the signed, hash-chained ledger
"""
from __future__ import annotations

import argparse
import hashlib
import os
import time
from typing import Optional

import httpx
from bittensor import sp_core
from mcp.server.mcpserver import MCPServer

from subnet.protocol.canonical import canonical_json
from subnet.protocol.ledger import entry_hash, head_message, verify_prediction_body
from subnet.protocol.signing import SignatureError, verify_commitment as verify_sig

API = os.environ.get("WARDMOTH_API", "http://127.0.0.1:8000").rstrip("/")
mcp = MCPServer(
    "wardmoth",
    instructions=("Wardmoth is a Bittensor subnet whose miners race to flag malicious npm and PyPI releases. "
                  "Use check_package before installing an unfamiliar dependency. Probabilities are calibrated "
                  "estimates, not verdicts; explain_risk shows the evidence behind them. Under 1 release in 1000 is "
                  "malicious, so 0.02 is already far above usual."),
)


def _get(path: str, **params) -> dict:
    r = httpx.get(f"{API}{path}", params={k: v for k, v in params.items() if v is not None}, timeout=30)
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail", r.text)
        except Exception:
            detail = r.text
        raise RuntimeError(f"Wardmoth API {r.status_code}: {detail}")
    return r.json()


def _band(p: Optional[float]) -> str:
    if p is None:
        return "no verdict yet"
    return "likely malicious" if p >= 0.5 else "suspicious" if p >= 0.02 else "low risk" if p >= 0.002 else "very low risk"


@mcp.tool()
def check_package(ecosystem: str, name: str, version: Optional[str] = None, wait_seconds: int = 45) -> dict:
    """Ask the Wardmoth network whether an npm or PyPI release is malicious.

    ecosystem: "npm" or "PyPI". version: omit for the latest release.
    If the release has not been seen yet it is queued for the miners and this call
    waits up to wait_seconds for their answers.
    """
    wait_seconds = max(0, min(int(wait_seconds), 120))
    deadline = time.time() + wait_seconds
    res = _get("/v1/check", ecosystem=ecosystem, name=name, version=version, submit="true")
    while time.time() < deadline and (not res.get("known") or res["verdict"]["probability_malicious"] is None):
        time.sleep(4)
        res = _get("/v1/check", ecosystem=ecosystem, name=name, version=version)
    if not res.get("known"):
        return {"status": "pending", "message": "The release is queued; ask again shortly.", "queued": res.get("queued")}
    v = res["verdict"]
    p = v["probability_malicious"]
    return {
        "status": "answered" if p is not None else "pending",
        "release": res["key"], "probability_malicious": p,
        "source": res.get("source", "real"),     # "synthetic" is a validator-made test package, not a registry release
        "assessment": _band(p), "miners_answered": v["answers"],
        "how_combined": v["method"], "label": {1: "malicious (confirmed by an advisory or takedown)", 0: "no advisory within the window"}.get(res["label"]),
        "label_stage": res.get("label_stage"),   # "provisional" (12 h) can still change; "final" is the 7-day settlement
        "note": "Probability is the network's calibrated estimate; it is not a guarantee in either direction.",
    }


@mcp.tool()
def explain_risk(ecosystem: str, name: str, version: Optional[str] = None) -> dict:
    """Explain a release's risk using the evidence miners attached to their answers."""
    res = _get("/v1/check", ecosystem=ecosystem, name=name, version=version)
    if not res.get("known"):
        if res.get("excluded"):
            return {"status": "not_scored", "message": res["message"]}
        return {"status": "unknown", "message": "No miner has assessed this release yet. Call check_package first."}
    signals: dict[str, dict] = {}
    for p in res.get("predictions", []):
        if p["abstain"]:
            continue
        for e in p["evidence"]:
            s = signals.setdefault(e["signal"], {"signal": e["signal"], "detail": e["detail"], "raised_by": 0, "weight": 0.0})
            s["raised_by"] += 1
            s["weight"] = max(s["weight"], abs(e.get("weight") or 0.0))
    ranked = sorted(signals.values(), key=lambda s: (-s["raised_by"], -s["weight"]))[:10]
    meta = res.get("metadata", {})
    facts = []
    if meta.get("install_scripts"):
        facts.append(f"runs install-time scripts: {', '.join(meta['install_scripts'])}")
    if res.get("first_publish"):
        facts.append("first release ever published under this name")
    if meta.get("has_provenance") is False and res["ecosystem"] == "npm":
        facts.append("no registry provenance attestation")
    if not (meta.get("repository") or meta.get("home_page") or meta.get("project_urls")):
        facts.append("no source repository linked")
    v = res["verdict"]
    return {"release": res["key"], "probability_malicious": v["probability_malicious"], "assessment": _band(v["probability_malicious"]),
            "registry_facts": facts, "evidence_from_miners": ranked,
            "miners": [{"uid": p["uid"], "model": p["model"], "p": p["probability_malicious"]} for p in res.get("predictions", []) if not p["abstain"]][:12]}


@mcp.tool()
def recent_alerts(min_probability: float = 0.5, limit: int = 20, ecosystem: Optional[str] = None) -> dict:
    """Latest releases the network rates at or above min_probability (newest first)."""
    res = _get("/v1/feed", min_p=max(0.0, min(1.0, min_probability)), limit=max(1, min(limit, 100)), ecosystem=ecosystem,
               source="real")          # synthetic challenges are never reported as alerts
    return {"alerts": [{"release": i["key"], "probability_malicious": i["verdict"]["probability_malicious"],
                        "first_publish": i["first_publish"], "confirmed": i["label"] == 1,
                        "first_seen_ns": i["first_seen_ns"]} for i in res["items"]],
            "totals": res["totals"]}


@mcp.tool()
def verify_commitment(challenge_id: str, miner_hotkey: str) -> dict:
    """Verify one miner answer without trusting the API: signature, entry hash, chain link and signed head.

    challenge_id: 64 hex characters. miner_hotkey: the miner's SS58 address.
    """
    e = _get("/v1/ledger/prediction", challenge_id=challenge_id, miner_hotkey=miner_hotkey)
    out: dict = {"ledger_seq": e["seq"], "received_ns": e["ts_ns"], "probability_malicious": e["body"]["p_ppm"] / 1e6,
                 "abstain": e["body"]["abstain"]}
    try:
        verify_prediction_body(e["body"])
        out["signature_valid"] = True
    except SignatureError as exc:
        out["signature_valid"] = False
        out["signature_error"] = str(exc)
    out["entry_hash_valid"] = entry_hash(e["seq"], e["kind"], e["ts_ns"], e["prev"], e["body"]) == e["hash"]
    prev_ok = True
    if e["seq"] > 0:
        prev = _get("/v1/ledger", start=e["seq"] - 1, limit=1)["entries"]
        prev_ok = bool(prev) and prev[0]["hash"] == e["prev"] and \
            entry_hash(prev[0]["seq"], prev[0]["kind"], prev[0]["ts_ns"], prev[0]["prev"], prev[0]["body"]) == prev[0]["hash"]
    out["chain_link_valid"] = prev_ok
    led = _get("/v1/ledger", start=e["seq"], limit=1)
    head = led.get("signed_head")
    if head:
        try:
            ok = sp_core.verify(head_message(head["seq"], head["hash"]), bytes.fromhex(head["signature"].removeprefix("0x")),
                                head["validator"], sp_core.CRYPTO_SR25519)
        except Exception:
            ok = False
        out["signed_head"] = {"seq": head["seq"], "hash": head["hash"], "validator": head["validator"], "signature_valid": bool(ok),
                              "covers_this_entry": head["seq"] >= e["seq"]}
    out["on_chain_anchors"] = [a for a in led.get("anchors", []) if a.get("ok")][:3]
    out["verified"] = bool(out["signature_valid"] and out["entry_hash_valid"] and out["chain_link_valid"])
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Wardmoth MCP server")
    ap.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--api", default=None, help="Wardmoth API base URL (default $WARDMOTH_API or http://127.0.0.1:8000)")
    a = ap.parse_args()
    global API
    if a.api:
        API = a.api.rstrip("/")
    if a.transport == "stdio":
        mcp.run("stdio")
    else:
        mcp.run("streamable-http", host=a.host, port=a.port)


if __name__ == "__main__":
    main()
