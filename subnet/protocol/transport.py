"""btauth/1 glue for FastAPI (miner side) and httpx (validator side).

Follows the v11 signed-requests guide: hash the raw received bytes before
parsing, rebuild the percent-encoded request target from the ASGI scope,
pin the sender's crypto scheme from server-side config, and keep a nonce
store so a captured request cannot be replayed.
"""
from __future__ import annotations

from typing import Callable, Iterable, Optional

import bittensor as bt
import httpx
from fastapi import HTTPException, Request


class ValidatorGate:
    """Authenticates btauth/1 requests and admits only allowed validator hotkeys."""

    def __init__(self, my_hotkey: str, allowed: Callable[[], Iterable[str]], max_age: float = 10.0):
        self.my_hotkey = my_hotkey
        self.allowed = allowed
        self.max_age = max_age
        self.nonces = bt.http_auth.InMemoryNonceStore()
        self._configured: frozenset[str] = frozenset()

    def _refresh_schemes(self) -> frozenset[str]:
        allowed = frozenset(self.allowed())
        if allowed != self._configured:
            bt.http_auth.configure_verifier(
                self.my_hotkey, trusted_sender_schemes={hk: bt.CRYPTO_SR25519 for hk in allowed})
            self._configured = allowed
        return allowed

    async def __call__(self, request: Request) -> str:
        body = await request.body()
        target = request.scope["raw_path"].decode("latin-1")
        if request.scope.get("query_string"):
            target += "?" + request.scope["query_string"].decode("latin-1")
        allowed = self._refresh_schemes()
        claimed = request.headers.get(bt.http_auth.HEADER_HOTKEY, "")
        if claimed not in allowed:
            raise HTTPException(status_code=403, detail="caller is not an allowed validator")
        try:
            caller = bt.http_auth.verify(
                request.headers, body, method=request.method, path=target,
                self_hotkey_ss58=self.my_hotkey, max_age=self.max_age, nonce_store=self.nonces,
            )
        except bt.http_auth.AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc))
        return caller.hotkey_ss58


class HotkeyAuth(httpx.Auth):
    """Signs each outgoing request with btauth/1, bound to one receiver."""
    requires_request_body = True

    def __init__(self, signer, receiver_ss58: str):
        self.signer = signer
        self.receiver = receiver_ss58

    def auth_flow(self, request: httpx.Request):
        request.headers.update(bt.http_auth.sign(
            self.signer, method=request.method, path=request.url.raw_path.decode("latin-1"),
            body=request.content, receiver_ss58=self.receiver,
        ))
        yield request
