"""The synthetic challenge source, validator side.

Order of events for one challenge, all of it in the ledger:

  commit   sha256(key, label, artifact, template, salt) is appended before anything is asked
  challenge the same commitment is inside the challenge id that every answer signs
  reveal   once the deadline has passed: label, template and salt. Anyone can recompute the
           commitment, and the artifact hash ties it to the exact bytes miners were sent

Each variant is a chimera: modules of several unrelated releases from across the registry's
history, refactored, so no release is its original (build.py, reservoir.py). Labels alternate
through a shuffled deck with equal numbers of each class and each source release is used once,
so neither "this is a made package" nor a second copy tells a miner anything. The templates
that are active change every day.
"""
from __future__ import annotations

import hashlib
import json
import logging
import random
import re
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Optional

import httpx

from subnet import traffic

from feeds.download import UnsafeArchive, fetch
from subnet.protocol.ledger import Ledger
from subnet.protocol.models import Release, sealed_commitment
from subnet.synthetic import build, catalog
from subnet.synthetic.build import suitable_base

from .store import Store

log = logging.getLogger("wardmoth.synthetic")
NS = 1_000_000_000
DECK_HALVES = (8, 16)           # a deck is half malicious, half benign, of a size miners cannot count on
ACTIVE_PER_KIND = 4             # templates of each kind in use on any one day
KEEP_ARTIFACTS_S = 48 * 3600
PARTS = 3                       # releases spliced into one variant
RESERVE = 24                    # source releases fetched when fewer than this are waiting


class Source:
    def __init__(self, store: Store, ledger: Ledger, data_dir: Path, *, private_catalog: Optional[Path] = None,
                 private_share: float = 1.0, rng: Optional[random.Random] = None,
                 client: Optional[httpx.Client] = None, supply: Optional[Callable[[int], list]] = None):
        self.supply = supply                   # ``supply(n)`` -> source releases; None: only what is offered
        self.store, self.ledger = store, ledger
        self.dir = Path(data_dir) / "artifacts"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.public, self.private = catalog.load(private_catalog)
        self.private_share = private_share if self.private else 0.0
        self.rng = rng or random.SystemRandom()
        self.client = client or traffic.client("synthetic", follow_redirects=False)
        self.bases: deque[Release] = deque(maxlen=300)
        self.deck: list[int] = []
        self.seed = store.get("synthetic_seed")
        if not self.seed:
            self.seed = secrets.token_hex(32)
            store.put("synthetic_seed", self.seed)

    def offer(self, rel: Release) -> None:
        """Make a release available to splice from."""
        if suitable_base(rel):
            self.bases.append(rel)

    def active(self, templates: list[dict], kind: str) -> list[dict]:
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        of_kind = sorted((t for t in templates if t["kind"] == kind),
                         key=lambda t: hashlib.sha256(f"{self.seed}|{day}|{t['id']}".encode()).hexdigest())
        return of_kind[:ACTIVE_PER_KIND]

    def pick(self, label: int) -> dict:
        kind = "malicious" if label else "benign"
        pool = self.private if self.rng.random() < self.private_share else self.public
        return self.rng.choice(self.active(pool, kind) or self.active(self.public, kind))

    def public_name(self, template_id: str) -> str:
        """Private templates are revealed by hash, so revealing a label does not publish them."""
        if any(t["id"] == template_id for t in self.public):
            return template_id
        return "private:" + hashlib.sha256(f"{self.seed}|{template_id}".encode()).hexdigest()[:12]

    def used(self, key: str) -> bool:
        return bool(self.store.one("SELECT 1 FROM sealed WHERE instr(' ' || base_key || ' ', ?) > 0", (f" {key} ",)))

    def parts(self) -> list[tuple[Release, bytes]]:
        """``PARTS`` unused releases with different names, downloaded. Fewer if the reserve runs out."""
        if self.supply and len(self.bases) < PARTS * 2:
            for rel in self.supply(RESERVE):
                self.offer(rel)
        parts: list[tuple[Release, bytes]] = []
        while self.bases and len(parts) < PARTS:
            base = self.bases[self.rng.randrange(len(self.bases))]
            self.bases.remove(base)
            if self.used(base.key()) or any(base.name == r.name for r, _ in parts):
                continue
            try:
                parts.append((base, fetch(base.tarball_url, base.tarball_integrity, client=self.client)))
            except (UnsafeArchive, httpx.HTTPError, OSError, ValueError) as exc:
                log.debug("source %s unavailable: %s", base.key(), exc)
        return parts

    def make(self, *, attempts: int = 4, now_ns: Optional[int] = None) -> Optional[str]:
        """Build one variant, seal its label and queue it. Returns the item key."""
        if not self.deck:
            half = self.rng.randrange(DECK_HALVES[0], DECK_HALVES[1] + 1)
            self.deck = [1] * half + [0] * half
            self.rng.shuffle(self.deck)
        label = self.deck[-1]
        for _ in range(attempts):
            parts = self.parts()
            if len(parts) < PARTS:
                return None
            template = self.pick(label)
            try:
                variant = build.chimera(parts, template, self.rng)
            except (UnsafeArchive, build.Unsuitable, OSError, ValueError, KeyError) as exc:
                log.debug("sources unsuitable: %s", exc)
                continue
            self.deck.pop()
            return self.seal(variant, " ".join(r.key() for r, _ in parts), now_ns=now_ns)
        return None

    def seal(self, variant: build.Variant, base_key: str, *, now_ns: Optional[int] = None) -> str:
        now_ns = now_ns or time.time_ns()
        key, salt, template = variant.release.key(), secrets.token_hex(32), self.public_name(variant.template)
        commitment = sealed_commitment(key=key, label=variant.label, artifact_sha256=variant.sha256,
                                       template=template, salt=salt)
        (self.dir / f"{variant.sha256}.tgz").write_bytes(variant.data)
        self.store.x("INSERT INTO sealed VALUES (?,?,?,?,?,?,?,?,NULL)",
                     (key, variant.label, template, salt, variant.sha256, commitment, base_key, now_ns))
        self.ledger.append("commit", {"key": key, "commitment": commitment, "artifact_sha256": variant.sha256})
        self.store.x("INSERT INTO items(key, ecosystem, name, version, published_ns, first_seen_ns, release, first_publish, source) "
                     "VALUES (?,?,?,?,?,?,?,?,'synthetic')",
                     (key, "npm", variant.release.name, variant.release.version, now_ns, now_ns,
                      variant.release.model_dump_json(), int(bool(variant.release.metadata["first_publish_of_name"]))))
        self.store.x("INSERT INTO schedule(item_key, stage, due_ns) VALUES (?,0,?)", (key, now_ns))
        return key

    def reveal(self, *, now_ns: Optional[int] = None, grace_s: float = 5) -> int:
        """Publish the label of every challenge whose deadline has passed."""
        now_ns = now_ns or time.time_ns()
        n = 0
        due = self.store.rows(
            "SELECT s.*, c.deadline_ns FROM sealed s JOIN challenges c ON c.item_key=s.item_key "
            "WHERE s.revealed_ns IS NULL AND c.answers != -1 AND c.deadline_ns < ?", (now_ns - int(grace_s * NS),))
        for s in due:
            e = self.ledger.append("reveal", {"key": s["item_key"], "label": s["label"], "template": s["template"],
                                              "salt": s["salt"], "artifact_sha256": s["artifact_sha256"]})
            self.store.x("UPDATE items SET label=?, label_ns=?, label_sources=?, labelled_at_ns=? WHERE key=?",
                         (s["label"], s["deadline_ns"] + 1, json.dumps([f"synthetic:{s['template']}"]), e.ts_ns, s["item_key"]))
            self.store.x("UPDATE sealed SET revealed_ns=? WHERE item_key=?", (now_ns, s["item_key"]))
            n += 1
        self.prune(now_ns)
        return n

    def prune(self, now_ns: int) -> None:
        for p in self.dir.glob("*.tgz"):
            if now_ns / NS - p.stat().st_mtime > KEEP_ARTIFACTS_S:
                p.unlink(missing_ok=True)


def serve_artifacts(directory: Path, host: str, port: int) -> ThreadingHTTPServer:
    """Serve sealed artifacts by hash, and nothing else, on a background thread."""
    directory = Path(directory)

    class Handler(BaseHTTPRequestHandler):
        timeout = 20

        def do_GET(self):  # noqa: N802 - the name the base class calls
            m = re.fullmatch(r"/v1/artifacts/([0-9a-f]{64})", self.path)
            path = directory / f"{m.group(1)}.tgz" if m else None
            if not path or not path.is_file():
                self.send_error(404)
                return
            data = path.read_bytes()
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, name="artifacts", daemon=True).start()
    return server
