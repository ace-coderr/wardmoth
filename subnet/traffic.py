"""Bytes received and sent, by source, and the daily budget they are held to.

Every outgoing HTTP client of the validator is built with ``client()``, whose transport counts what goes
over the wire at the HTTP layer: request and response headers (estimated from their text) and bodies as
they travel, so a gzip response counts compressed. TLS and TCP framing are not included, which is a few
percent. The chain connection is a long-lived websocket and is read from the kernel's own counters for
that socket. ``interface`` is the machine's network card, for every program on it, to show how much the
counted sources leave out.

``local`` sources (the miners on this machine) are listed but are not network data and do not count
against the budget.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

import httpx

SOURCES = ("npm_changes", "npm_documents", "npm_tarballs", "pypi", "osv", "chain", "miners", "other")
LOCAL = frozenset({"miners"})
OK_BELOW, PAUSE_AT = 0.85, 1.0       # fractions of the daily budget: past the first it saves, at the second it pauses


def classify(host: str, path: str) -> str:
    host = host.lower()
    if host == "replicate.npmjs.com":
        return "npm_changes"
    if host == "registry.npmjs.org":
        return "npm_tarballs" if path.endswith(".tgz") else "npm_documents"
    if host in ("osv-vulnerabilities.storage.googleapis.com", "api.osv.dev"):
        return "osv"
    if host in ("pypi.org", "files.pythonhosted.org"):
        return "pypi"
    return "other"


class Meter:
    """Counts since the last ``drain``, by source: [bytes received, bytes sent, requests]."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.counts: dict[str, list[int]] = {}
        self.events: dict[str, int] = {}

    def add(self, source: str, rx: int = 0, tx: int = 0, n: int = 0) -> None:
        with self.lock:
            c = self.counts.setdefault(source, [0, 0, 0])
            c[0] += rx
            c[1] += tx
            c[2] += n

    def count(self, name: str, n: int = 1) -> None:
        """A plain count (documents fetched, changes seen) kept beside the bytes."""
        with self.lock:
            self.events[name] = self.events.get(name, 0) + n

    def peek(self) -> dict[str, list[int]]:
        with self.lock:
            return {k: list(v) for k, v in self.counts.items()}

    def drain(self) -> dict[str, list[int]]:
        with self.lock:
            out, self.counts = self.counts, {}
        return out

    def drain_events(self) -> dict[str, int]:
        with self.lock:
            out, self.events = self.events, {}
        return out


METER = Meter()


def _head_bytes(first: str, headers) -> int:
    return len(first) + 4 + sum(len(k) + len(v) + 4 for k, v in headers.items())


class _Counted(httpx.SyncByteStream):
    def __init__(self, inner, source: str, meter: Meter) -> None:
        self.inner, self.source, self.meter = inner, source, meter

    def __iter__(self):
        for chunk in self.inner:
            self.meter.add(self.source, rx=len(chunk))
            yield chunk

    def close(self) -> None:
        self.inner.close()


class Transport(httpx.HTTPTransport):
    def __init__(self, *a, meter: Meter = METER, label: str = "", **kw) -> None:
        super().__init__(*a, **kw)
        self.meter, self.label = meter, label

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        source = classify(request.url.host, request.url.path)
        if self.label and source != "other":
            source += "_" + self.label
        sent = _head_bytes(f"{request.method} {request.url.raw_path.decode()} HTTP/1.1", request.headers)
        sent += int(request.headers.get("content-length") or 0)
        response = super().handle_request(request)
        self.meter.add(source, rx=_head_bytes("HTTP/1.1 200 OK", response.headers), tx=sent, n=1)
        response.stream = _Counted(response.stream, source, self.meter)
        return response


def client(label: str = "", **kw) -> httpx.Client:
    """An ``httpx.Client`` that counts what it sends and receives. A label, such as ``synthetic``, is added to
    the source name, so that what the generator takes can be told from what the feeds take."""
    return httpx.Client(transport=Transport(label=label), **kw)


# ---------- the chain and the card, read from the kernel ----------

def _ss_rows() -> list[tuple[str, str, int, int]]:
    """(remote address, bytes received, bytes sent) for each established TCP connection of this process."""
    out = subprocess.run(["ss", "-tinpH"], capture_output=True, text=True, timeout=10).stdout.splitlines()
    rows, head = [], None
    for line in out:
        if not line.startswith((" ", "\t")):
            head = line.split()
            continue
        if not head or len(head) < 5 or f"pid={os.getpid()}," not in " ".join(head):
            continue
        rx, tx = _field(line, "bytes_received"), _field(line, "bytes_sent")
        rows.append((head[4].rsplit(":", 1)[0].strip("[]"), head[3] + ">" + head[4], rx, tx))
    return rows


def _field(line: str, key: str) -> int:
    i = line.find(key + ":")
    if i < 0:
        return 0
    j = i + len(key) + 1
    k = j
    while k < len(line) and line[k].isdigit():
        k += 1
    return int(line[j:k] or 0)


class Kernel:
    """Bytes of the chain connection (matched by the addresses its host name resolves to) and of the card."""

    def __init__(self, chain_host: Optional[str]) -> None:
        self.host, self.seen, self.card = chain_host, {}, None
        self.ok = True

    def chain(self) -> tuple[int, int]:
        if not self.host or not self.ok:
            return 0, 0
        try:
            ips = {a[4][0] for a in socket.getaddrinfo(self.host, None)}
            rows = _ss_rows()
        except (OSError, subprocess.SubprocessError):
            self.ok = False                       # no ss, or no way to resolve: say nothing rather than guess
            return 0, 0
        rx = tx = 0
        for ip, conn, r, t in rows:
            if ip not in ips:
                continue
            before = self.seen.get(conn, (0, 0))
            rx += r - before[0] if r >= before[0] else r        # a lower count is a new connection
            tx += t - before[1] if t >= before[1] else t
            self.seen[conn] = (r, t)
        return rx, tx

    def interface(self) -> tuple[int, int]:
        """Bytes through every network interface but loopback since the last call."""
        try:
            rx = tx = 0
            for line in open("/proc/net/dev", encoding="ascii").read().splitlines()[2:]:
                name, _, rest = line.partition(":")
                if name.strip() == "lo":
                    continue
                f = rest.split()
                rx, tx = rx + int(f[0]), tx + int(f[8])
        except (OSError, ValueError, IndexError):
            return 0, 0
        before, self.card = self.card, (rx, tx)
        if before is None:
            return 0, 0
        return (rx - before[0] if rx >= before[0] else rx), (tx - before[1] if tx >= before[1] else tx)


# ---------- the day, the hourly line and the budget ----------

def _day(now: Optional[float] = None) -> str:
    return datetime.fromtimestamp(now if now is not None else time.time(), tz=timezone.utc).strftime("%Y-%m-%d")


def _hour(now: Optional[float] = None) -> str:
    return datetime.fromtimestamp(now if now is not None else time.time(), tz=timezone.utc).strftime("%Y-%m-%dT%H")


def _merge(into: dict, add: dict) -> None:
    for k, v in add.items():
        c = into.setdefault(k, [0, 0, 0])
        for i in range(3):
            c[i] += v[i]


class Traffic:
    """Keeps the day's totals and the hourly lines in the validator's data directory, across restarts."""

    def __init__(self, data_dir: Path, budget_bytes: int, *, meter: Meter = METER, kernel: Optional[Kernel] = None,
                 log_name: str = "traffic.jsonl", state_name: str = "traffic_state.json") -> None:
        self.dir, self.budget, self.meter, self.kernel = Path(data_dir), int(budget_bytes), meter, kernel
        self.path, self.log = self.dir / state_name, self.dir / log_name
        try:
            s = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            s = {}
        self.day = s.get("day") or _day()
        self.today: dict = s.get("today", {})
        self.line: dict = s.get("line", {})
        self.events_today: dict = s.get("events_today", {})
        self.events_line: dict = s.get("events_line", {})
        self.line_hour = s.get("line_hour") or _hour()
        self.card = s.get("card", [0, 0])
        self.card_line = s.get("card_line", [0, 0])
        if self.day != _day():
            self.day, self.today, self.events_today = _day(), {}, {}

    # what is counted against the budget: everything that crosses the network, not what stays on this machine
    def _spent(self, today: dict) -> int:
        return sum(v[0] + v[1] for k, v in today.items() if k not in LOCAL)

    def used_today(self) -> int:
        if self.day != _day():
            return self._spent(self.meter.peek())
        merged = {k: list(v) for k, v in self.today.items()}
        _merge(merged, self.meter.peek())
        return self._spent(merged)

    def state(self) -> str:
        used = self.used_today()
        if self.budget <= 0:
            return "ok"
        return "paused" if used >= PAUSE_AT * self.budget else "saving" if used >= OK_BELOW * self.budget else "ok"

    def pace_allows(self, now: Optional[float] = None, share: float = 1.0) -> bool:
        """Spend the day's budget evenly: by the time a fraction of the day has gone, at most that fraction
        (and a tenth at the start) of the budget has been used. Cheap, essential fetches ignore this. A ``share``
        below 1 stops sooner: what gives way first to the budget asks with one."""
        now = time.time() if now is None else now
        elapsed = (now % 86400) / 86400
        return self.budget <= 0 or self.used_today() < share * self.budget * (0.1 + 0.9 * elapsed)

    def sample(self, now: Optional[float] = None) -> None:
        """Fold the counts into the day, write the state, and close the hourly line when the hour is over."""
        now = time.time() if now is None else now
        if self.kernel:
            rx, tx = self.kernel.chain()
            if rx or tx:
                self.meter.add("chain", rx=rx, tx=tx)
            crx, ctx = self.kernel.interface()
            self.card_line = [self.card_line[0] + crx, self.card_line[1] + ctx]
        drained, events = self.meter.drain(), self.meter.drain_events()
        if self.day != _day(now):
            self.day, self.today, self.events_today = _day(now), {}, {}
        _merge(self.today, drained)
        _merge(self.line, drained)
        for target in (self.events_today, self.events_line):
            for k, n in events.items():
                target[k] = target.get(k, 0) + n
        if self.line_hour != _hour(now):
            record = {"at": self.line_hour + ":00:00Z", "sources": {k: {"rx": v[0], "tx": v[1], "requests": v[2]}
                                                                  for k, v in sorted(self.line.items())},
                      "counts": dict(sorted(self.events_line.items())),
                      "interface": {"rx": self.card_line[0], "tx": self.card_line[1]}}
            with open(self.log, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
            self.line, self.events_line, self.line_hour, self.card_line = {}, {}, _hour(now), [0, 0]
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"day": self.day, "today": self.today, "line": self.line, "line_hour": self.line_hour,
                                   "events_today": self.events_today, "events_line": self.events_line,
                                   "card": self.card, "card_line": self.card_line,
                                   "budget": self.budget, "status": self.state(), "at": int(now)}), encoding="utf-8")
        os.replace(tmp, self.path)
