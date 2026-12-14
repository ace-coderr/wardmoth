"""How long the network takes right now: one name lookup and one connection to the chain endpoint.

The validator asks once a minute, so that the uptime log can tell a slow network from a chain that is
out of reach and from a laptop that is asleep. Standard library only; nothing is sent to the chain
beyond the request that opens a websocket.
"""
from __future__ import annotations

import base64
import os
import socket
import ssl
import time
from typing import Optional
from urllib.parse import urlsplit

TIMEOUT_S = 10.0


def probe(url: str, timeout: float = TIMEOUT_S) -> dict[str, Optional[int]]:
    """Milliseconds to look the endpoint's name up (``dns_ms``) and then to open a websocket to it
    (``chain_ms``: TCP, TLS and the upgrade). None for a step that failed."""
    parts = urlsplit(url)
    host, secure = parts.hostname, parts.scheme == "wss"
    port = parts.port or (443 if secure else 80)
    elapsed = lambda since: int(round((time.monotonic() - since) * 1000))
    start = time.monotonic()
    try:
        family, kind, proto, _, address = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0]
    except (OSError, UnicodeError):
        return {"dns_ms": None, "chain_ms": None}
    out: dict[str, Optional[int]] = {"dns_ms": elapsed(start), "chain_ms": None}
    start = time.monotonic()
    conn = socket.socket(family, kind, proto)
    try:
        conn.settimeout(timeout)
        conn.connect(address)
        if secure:
            conn = ssl.create_default_context().wrap_socket(conn, server_hostname=host)
        key = base64.b64encode(os.urandom(16)).decode()
        conn.sendall((f"GET {parts.path or '/'} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
                      f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        if conn.recv(64).startswith(b"HTTP/1.1 101"):
            out["chain_ms"] = elapsed(start)
    except (OSError, ValueError):
        pass
    finally:
        conn.close()
    return out
