"""Wardmoth validator.

Loops (all in one process):
  feed      poll npm and PyPI for new releases; sample which to challenge; schedule stages
  challenge send due challenges to every serving miner (btauth/1), verify and ledger the answers
  label     sync OSV MAL advisories; label items (provisionally) as they mature; ledger the labels
  rounds    close a round when enough labelled items exist; score; update the moving average
  settle    7 days on, label each round again with everything known and correct the average
  weights   set weights on chain (v11 SetWeights: commit-reveal handled by the SDK)
  anchor    publish the signed ledger head and commit it on chain

With --synthetic-per-hour it also runs the second source (synthetic.py): mutation challenges
with sealed labels, scored in their own rounds and their own moving average.

Everything a weight depends on is in the hash-chained ledger, so anyone can
recompute it (see scripts/audit_rounds.py and the /v1/ledger API).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import os
import random
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import bittensor as bt
import httpx

from feeds import inert, selection
from feeds.registry import NpmFeed, PypiFeed, TooBig
from groundtruth.labeler import SECURITY_HOLDING, Labeler
from groundtruth.osv import AdvisoryStore, sync as osv_sync
from subnet import netprobe, traffic
from subnet.chain import Chain, ChainUnreachable, Peer, execute, load_wallet, peers, tao
from subnet.protocol.ledger import OPEN_SEQ_SQL, SEAL_MARGIN_NS, Ledger, head_message, prediction_body
from subnet.protocol.models import Challenge, Prediction, Release, Sealed
from subnet.protocol.signing import SignatureError, verify_prediction
from subnet.protocol.transport import HotkeyAuth
from subnet.config import FINAL_HOURS, PROVISIONAL_HOURS
from subnet.scoring.engine import Params

from subnet.synthetic import reservoir

from . import gating, settlement, synthetic
from .store import Store

log = logging.getLogger("wardmoth.validator")
NS = 1_000_000_000
MINER_SLOTS = 32               # challenges in flight per miner
MAX_OPEN = 8                   # challenges open at once: a backlog is worked off, never fired all together
LATE_AFTER_S = 1800            # a registry release this far past its due time is dropped, not sent late
MAX_ANSWER_BYTES = 64 * 1024
CHAIN_OUTAGE_S = 120           # a shorter failure to reach the chain is not logged as an outage
# how long one pass of each loop may run before the process is restarted: a chain or network
# call that never returns cannot be cancelled from inside, so the supervisor starts a fresh one
STUCK_AFTER_S = {"metagraph": 300, "feed": 900, "requests": 600, "label": 3600, "rounds": 900, "settlement": 3600,
                 "weights": 600, "anchor": 600, "synthetic": 900, "reveal": 900, "gate": 3600, "network": 300,
                 "traffic": 300, "catchup": 900}
SYNTHETIC_PACE = 0.85          # the generator stops at this share of the day's pace line; real releases keep the rest of it
SPARE_TOKENS = 5               # a catch-up leaves this many of the per-minute tokens to releases that are happening now
CATCH_UP_BATCH = 100


@dataclass
class Config:
    endpoint: str
    netuid: int
    wallet_name: str
    wallet_path: str
    hotkey: str
    data_dir: Path
    maturity_s: float = PROVISIONAL_HOURS * 3600   # provisional window
    final_s: float = FINAL_HOURS * 3600           # final settlement window
    window_s: float = 60
    stages_s: tuple[float, ...] = (0, 1800, 4 * 3600, 24 * 3600)
    max_per_min: int = 6
    update_sample: float = 0.05
    update_selection: str = "random"          # "young": the updates feed.selection picks, plus ``blind_sample`` of the rest; "random": ``update_sample`` of all
    blind_sample: float = selection.BLIND_SHARE
    catch_up_hours: float = 0                 # first releases from this far back, looked at after a stop; 0 is off
    pypi_update_sample_ratio: float = 0.2     # PyPI is only watched, so its updates are sampled at this fraction of npm's rate
    max_update_unpacked: int = 3_000_000      # an update bigger than this (unpacked) is not downloaded; a new package always is
    daily_bytes: int = 1_000_000_000          # the most it uses from the network in a UTC day; 0 is no limit
    ecosystems: tuple[str, ...] = ("npm", "PyPI")
    weights_every_s: float = 1500            # testnet accepts weights about every 100 blocks (20 min)
    anchor_every_s: float = 3600
    gate_every_s: float = 86400             # how often the real-world gate is evaluated
    round_min_items: int = 50
    round_min_positives: int = 3
    seed_osv_hours: float = 48
    synthetic_per_hour: float = 0            # 0 switches the synthetic source off
    synthetic_round_items: int = 40
    synthetic_round_positives: int = 10
    artifact_host: str = "0.0.0.0"
    artifact_port: int = 8300
    private_catalog: Optional[Path] = None
    demo: bool = False                        # offline demo source: the synthetic challenges are made from the bundled demo corpus
    offline: bool = False                     # nothing is read from the internet: no feeds, no advisory sync, no synthetic source


def _ns(iso: str) -> int:
    from groundtruth.osv import parse_ts, to_ns
    try:
        return to_ns(parse_ts(iso))
    except Exception:
        return time.time_ns()


class Validator:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.params = Params(min_items=cfg.round_min_items, min_positives=cfg.round_min_positives,
                             gate_looks=max(1, math.ceil(Params.gate_window_days * 86400 / cfg.gate_every_s)))
        self.wallet = load_wallet(cfg.wallet_name, cfg.wallet_path, cfg.hotkey)
        self.hotkey = self.wallet.hotkey.ss58_address
        self._link: Optional[Chain] = None
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.store = Store(cfg.data_dir / "validator.sqlite")
        self.ledger = Ledger(cfg.data_dir / "ledger.sqlite")
        self.advisories = AdvisoryStore(cfg.data_dir / "advisories.sqlite")
        self.labeler = Labeler(self.advisories, cfg.maturity_s)
        self.final_labeler = Labeler(self.advisories, cfg.final_s)
        self.peers: list[Peer] = []
        self.owner_uid = 0
        self.traffic = traffic.Traffic(cfg.data_dir, cfg.daily_bytes)
        self.npm = NpmFeed(since=self.store.get("npm_seq"), pick=self.pick_update,
                           candidate=self.pick_candidate if cfg.update_selection == "young" else None)
        self.pypi = PypiFeed(since=self.store.get("pypi_serial"), pick=lambda name: self.pick_update(name, self.cfg.pypi_update_sample_ratio))
        self.bucket = float(cfg.max_per_min)
        self.bucket_at = time.monotonic()
        self.rng = random.Random()
        # no shared connection cap: a miner that hangs must only ever use up its own slots
        self.http = httpx.AsyncClient(follow_redirects=False,
                                      limits=httpx.Limits(max_connections=None, max_keepalive_connections=64))
        self.slots: dict[str, asyncio.Semaphore] = {}
        self.busy: dict[str, float] = {}      # loop name -> monotonic start of the pass now running
        self.synthetic = None
        if cfg.demo:
            from subnet.synthetic import demo
            self.synthetic = demo.DemoSource(self.store, self.ledger, cfg.data_dir)
        elif cfg.synthetic_per_hour > 0:
            self.synthetic = synthetic.Source(self.store, self.ledger, cfg.data_dir, private_catalog=cfg.private_catalog,
                                              supply=reservoir.sample)
        policy = {"selection": cfg.update_selection, "blind_sample": cfg.blind_sample, "catch_up_hours": cfg.catch_up_hours}
        was = self.store.get("policy") or {}
        if {k: was.get(k) for k in policy} != policy:       # when the way releases are chosen last changed: the gate's projection counts from it
            self.store.put("policy", {**policy, "since_ns": time.time_ns()})
        self.synthetic_params = replace(self.params, min_items=cfg.synthetic_round_items,
                                        min_positives=cfg.synthetic_round_positives)
        self.store.put("config", {"netuid": cfg.netuid, "validator": self.hotkey, "maturity_s": cfg.maturity_s, "final_s": cfg.final_s,
                                  "window_s": cfg.window_s, "stages_s": list(cfg.stages_s),
                                  "max_per_min": cfg.max_per_min, "update_sample": cfg.update_sample,
                                  "update_selection": cfg.update_selection, "blind_sample": cfg.blind_sample,
                                  "catch_up_hours": cfg.catch_up_hours,
                                  "params": self.params.__dict__,
                                  "synthetic": {"per_hour": cfg.synthetic_per_hour, "round_items": cfg.synthetic_round_items,
                                                "round_positives": cfg.synthetic_round_positives}})

    # ---------- metagraph ----------
    def chain(self, fn):
        """``fn(subtensor)``. An endpoint that is down must not stop the validator: it can still ask
        miners, score and keep its records, and write to the chain later (``subnet.chain.Chain``)."""
        if self._link is None:
            was = (self.store.get("chain") or {}).get("down_since_ns")
            self._link = Chain(self.cfg.endpoint, on_change=self.chain_changed, down_since_ns=was)
        return self._link.call(fn)

    def chain_changed(self, down_since_ns: int, up_at_ns: Optional[int]) -> None:
        """Keep the outage for the uptime log: ``/v1/uptime`` shows it apart from the laptop sleeping."""
        if up_at_ns is None:
            self.store.put("chain", {"down_since_ns": down_since_ns})
            return
        self.store.put("chain", {})
        if up_at_ns - down_since_ns < CHAIN_OUTAGE_S * 1_000_000_000:
            return                                  # the public endpoint often misses one handshake
        stamp = lambda ns: datetime.fromtimestamp(ns / 1e9, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(Path(self.cfg.data_dir) / "chain.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"at": stamp(down_since_ns), "until": stamp(up_at_ns), "kind": "chain",
                                "cause": "The testnet chain endpoint could not be reached."}) + "\n")
        log.info("chain reachable again after %.0f min", (up_at_ns - down_since_ns) / 6e10)

    def first_peers(self) -> None:
        """At start: the miners from the chain, or as last seen there while it cannot be reached."""
        try:
            self.refresh_peers()
        except Exception as exc:
            net = self.store.get("network") or {}
            self.peers = [Peer(n["uid"], n["hotkey"], n["coldkey"], n["axon"], n["validator_permit"], n["stake"])
                          for n in net.get("neurons", [])]
            self.owner_uid = net.get("owner_uid", 0)
            log.warning("chain unreachable at start (%s): %d miners last seen on it", exc, len(self.miners()))
            # With none seen yet there is nobody to ask until the metagraph loop gets through.

    def refresh_peers(self) -> None:
        mg, seen = self.chain(lambda sub: (sub.subnets.metagraph(self.cfg.netuid), peers(sub, self.cfg.netuid)))
        self.peers = seen
        owner = next((n.uid for n in mg.neurons if n.hotkey == mg.owner_hotkey), 0)
        self.owner_uid = owner
        self.store.put("network", {
            "block": mg.block, "netuid": mg.netuid, "tempo": mg.tempo, "owner_uid": owner,
            "owner_hotkey": mg.owner_hotkey, "updated_ns": time.time_ns(),
            "neurons": [{"uid": n.uid, "hotkey": n.hotkey, "coldkey": n.coldkey, "axon": n.axon,
                         "validator_permit": bool(n.validator_permit), "stake": tao(n.total_stake),
                         "incentive": n.incentive, "dividends": n.dividends,
                         "emission": tao(n.emission), "last_update": n.last_update}
                        for n in mg.neurons]})

    def miners(self) -> list[Peer]:
        return [p for p in self.peers if p.axon and p.hotkey != self.hotkey]

    # ---------- feed ----------
    def _refill(self) -> None:
        now = time.monotonic()
        self.bucket = min(self.cfg.max_per_min, self.bucket + (now - self.bucket_at) * self.cfg.max_per_min / 60)
        self.bucket_at = now

    def _take_token(self) -> bool:
        self._refill()
        if self.bucket >= 1:
            self.bucket -= 1
            return True
        return False

    def pick_update(self, name: str, scale: float = 1.0) -> bool:
        """Whether to fetch the document of a package that was updated (not created). A fixed share of them,
        and fewer when the day's data budget is being used faster than the day passes."""
        if self.traffic.state() == "paused" or not self.traffic.pace_allows():
            traffic.METER.count("updates_not_fetched_for_budget")
            return False
        share = self.cfg.blind_sample if self.cfg.update_selection == "young" and scale == 1.0 else self.cfg.update_sample
        return self.rng.random() < share * scale

    def pick_candidate(self, name: str) -> bool:
        """Whether to fetch the document of a young unscoped package's update (feed.selection decides from it whether
        to take it). Held to the day's pace like any other update fetch."""
        if self.traffic.state() == "paused" or not self.traffic.pace_allows():
            traffic.METER.count("updates_not_fetched_for_budget")
            return False
        return True

    def admit(self, rel: Release, forced: bool = False, catch_up: bool = False) -> bool:
        if rel.version == SECURITY_HOLDING or self.store.one("SELECT 1 FROM items WHERE key=?", (rel.key(),)):
            if catch_up:
                traffic.METER.count("catch_up_skipped_is_the_holding_release" if rel.version == SECURITY_HOLDING else "catch_up_skipped_already_challenged")
            return False     # npm's own holding package is a takedown notice, not a release
        if not forced and self.advisories.lookup(rel.ecosystem, rel.name, rel.version):
            traffic.METER.count("catch_up_skipped_advisory_known" if catch_up else "releases_skipped_advisory_known")
            return False     # its answer is already public: nobody can be first to give it
        known_inert = self.store.one("SELECT 1 FROM excluded WHERE key=?", (rel.key(),))
        if known_inert and not forced:
            if catch_up:
                traffic.METER.count("catch_up_skipped_already_set_aside")
            return False
        first = bool(rel.metadata.get("first_publish_of_name"))
        if catch_up and not first:
            traffic.METER.count("catch_up_skipped_not_first")
            return False
        chosen = rel.name in (self.npm.sampled if rel.ecosystem == "npm" else self.pypi.sampled)   # sampled before its documents were fetched
        if not forced and not first and not chosen and self.rng.random() >= self.cfg.update_sample:
            return False
        if not forced and not first and (rel.metadata.get("unpacked_size") or 0) > self.cfg.max_update_unpacked:
            traffic.METER.count("not_downloaded_too_big")
            return False
        # the package file is the dearest download: an update waits for the day's pace, a new package only for the cap
        if not forced and (self.traffic.state() == "paused" or (not first and not self.traffic.pace_allows())):
            traffic.METER.count("not_downloaded_for_budget")
            return False
        if not rel.tarball_url or (not forced and not self._take_token()):
            return False
        if not known_inert and inert.check(rel, self.npm.client):
            if catch_up:
                traffic.METER.count("catch_up_set_aside_nothing_to_run")
            self.exclude(rel)
            if not forced:       # someone who asked still gets the miners' answers
                self.bucket += 1
                return False
        now = time.time_ns()
        pub = _ns(rel.published_at)
        self.store.x("INSERT INTO items(key, ecosystem, name, version, published_ns, first_seen_ns, release, first_publish, source) "
                     "VALUES (?,?,?,?,?,?,?,?,?)",
                     (rel.key(), rel.ecosystem, rel.name, rel.version, pub, now, rel.model_dump_json(), int(first),
                      "api" if forced else "catchup" if catch_up else "feed"))
        for stage, off in enumerate(self.cfg.stages_s):
            due = now + int(off * NS)
            # a release found late is looked at once, now, and is not in a provisional round: its first look is its only one
            if (stage == 0) if catch_up else due < pub + int(self.cfg.maturity_s * NS):
                self.store.x("INSERT OR IGNORE INTO schedule(item_key, stage, due_ns) VALUES (?,?,?)", (rel.key(), stage, due))
        return True

    def exclude(self, rel: Release) -> None:
        """A release with nothing to run is never scored. The ledger names it, so anyone can re-check."""
        self.ledger.append("excluded", {"key": rel.key(), "tarball_url": rel.tarball_url,
                                        "integrity": rel.tarball_integrity, "reason": inert.REASON})
        self.store.x("INSERT OR IGNORE INTO excluded VALUES (?,?,?)", (rel.key(), inert.REASON, time.time_ns()))

    def exclude_inert_backlog(self) -> int:
        """Releases admitted before anything looked inside them, and not yet in a round."""
        n = 0
        for row in self.store.rows("SELECT release FROM items WHERE source != 'synthetic' AND round_id IS NULL "
                                   "AND key NOT IN (SELECT key FROM excluded)"):
            rel = Release.model_validate_json(row["release"])
            if inert.check(rel, self.npm.client):
                self.exclude(rel)
                n += 1
        self.store.put("inert_backlog_done", time.time_ns())
        log.info("%d waiting releases have nothing to run and will not be scored", n)
        return n

    def poll_feeds(self) -> int:
        n = 0
        paused = self.traffic.state() == "paused"
        if paused:
            traffic.METER.count("polls_paused_for_budget")
        now = time.time()
        # after a stop, an outage or a pause the backlog is not replayed: a release that old is past its first looks
        stale = now - self.store.get("feeds_polled_at", now) > 600
        if "npm" in self.cfg.ecosystems and not paused:
            try:
                if self.npm.since is not None and (stale or self.store.get("npm_head_checked", 0) < now - 300):
                    self.store.put("npm_head_checked", now)
                    behind_from = self.npm.since
                    skipped = self.npm.skip_ahead()
                    if skipped:
                        traffic.METER.count("npm_changes_skipped", skipped)
                        log.warning("npm feed %d changes behind; skipping ahead", skipped)
                        self.start_catch_up(behind_from, self.npm.since)
                for rel in self.npm.poll(limit=300):
                    n += self.admit(rel)
                self.store.put("npm_seq", self.npm.since)
            except Exception as exc:
                log.warning("npm poll failed: %s", exc)
        if "PyPI" in self.cfg.ecosystems and not paused and self.traffic.state() == "ok":     # PyPI is only watched: first to go
            try:
                if self.pypi.since is not None and stale:
                    skipped = self.pypi.skip_ahead()
                    if skipped:
                        traffic.METER.count("pypi_changes_skipped", skipped)
                        log.warning("PyPI feed %d changes behind; skipping ahead", skipped)
                for rel in self.pypi.poll(limit=300):
                    n += self.admit(rel)
                self.store.put("pypi_serial", self.pypi.since)
            except Exception as exc:
                log.warning("pypi poll failed: %s", exc)
        if not paused:
            self.store.put("feeds_polled_at", now)
        return n

    # ---------- catch-up ----------
    def start_catch_up(self, since: int, until: int) -> None:
        """After a stop, the first releases in the changes that were skipped are still worth a look: most
        advisories come a day or more after the release. Remember where to read; ``catch_up_pass`` does it."""
        if self.cfg.catch_up_hours <= 0 or "npm" not in self.cfg.ecosystems:
            return
        start = max(since, until - selection.CATCH_UP_SEQ)
        old = self.store.get("catch_up")
        if old:                                            # a stop during one: what it had not read is still to read
            start = min(start, old["seq"])
        self.store.put("catch_up", {"seq": start, "end": until, "names": old["names"] if old else [], "synced": False,
                                    "not_before": time.time() - self.cfg.catch_up_hours * 3600})
        log.info("catch-up: reading %d changes for first releases from the last %.0f hours", until - start, self.cfg.catch_up_hours)

    def catch_up_pass(self) -> int:
        """Read the skipped changes for packages at their first revision, then look at each one that is still served,
        was published inside the window, has no advisory yet and has something in it to run."""
        st = self.store.get("catch_up")
        if not st or self.traffic.state() == "paused":
            return 0
        began, n = time.monotonic(), 0
        while st["seq"] < st["end"] and time.monotonic() - began < 120:
            names, last, rows = self.npm.scan_first_revisions(st["seq"])
            traffic.METER.count("catch_up_rows_read", rows)
            known = set(st["names"])
            st["names"] += [x for x in names if x not in known]
            traffic.METER.count("catch_up_names", len([x for x in names if x not in known]))
            st["seq"] = st["end"] if not rows or last <= st["seq"] else min(last, st["end"])
            self.store.put("catch_up", st)
            self.busy["catchup"] = time.monotonic()
        if st["seq"] < st["end"]:
            return 0
        if st["names"] and not st["synced"]:
            try:
                osv_sync(self.advisories, lookback_hours=self.cfg.seed_osv_hours)    # so a release already named is not asked about
            except Exception as exc:
                log.warning("osv sync before the catch-up failed: %s", exc)
            st["synced"] = True
        from concurrent.futures import ThreadPoolExecutor

        def fetch(name):
            try:
                return self.npm.first_release(name, st["not_before"])
            except TooBig:
                return None
            except Exception as exc:
                log.debug("catch-up %s: %s", name, exc)
                return None
        while st["names"] and time.monotonic() - began < 240 and self.traffic.state() != "paused":
            batch = st["names"][:CATCH_UP_BATCH]
            traffic.METER.count("catch_up_documents", len(batch))
            with ThreadPoolExecutor(12) as pool:
                found = [r for r in pool.map(fetch, batch) if r]
            found.sort(key=lambda r: r.published_at, reverse=True)
            for rel in found:
                while self.bucket < SPARE_TOKENS + 1 and time.monotonic() - began < 240:
                    self._refill()
                    time.sleep(1)
                if self.bucket < SPARE_TOKENS + 1:
                    return n
                if self.admit(rel, catch_up=True):
                    n += 1
                    traffic.METER.count("catch_up_challenged")
            st["names"] = st["names"][len(batch):]
            self.store.put("catch_up", st)
            self.busy["catchup"] = time.monotonic()
        if not st["names"]:
            self.store.put("catch_up", None)
            log.info("catch-up done")
        return n

    def drain_requests(self) -> int:
        """On-demand checks queued through the public API (/v1/check?submit=1)."""
        import sqlite3
        path = self.cfg.data_dir / "requests.sqlite"
        if not path.exists():
            return 0
        c = sqlite3.connect(str(path))
        n = 0
        try:
            for rid, eco, name, version in c.execute(
                    "SELECT id, ecosystem, name, version FROM requests WHERE status='queued' ORDER BY id LIMIT 10").fetchall():
                try:
                    if eco == "npm":
                        rel = self.npm.latest_release(name) if not version else None
                        if version:
                            from feeds.registry import NPM_REGISTRY, npm_path, npm_release
                            r = self.npm.client.get(f"{NPM_REGISTRY}/{npm_path(name)}", timeout=20)
                            rel = npm_release(r.json(), version) if r.status_code == 200 else None
                    else:
                        if not version:
                            r = self.pypi.client.get(f"https://pypi.org/pypi/{name}/json", timeout=20)
                            version = r.json()["info"]["version"] if r.status_code == 200 else None
                        rel = self.pypi.release(name, version, attempts=1) if version else None
                    if rel is None:
                        status, detail = "not_found", "release not found on the registry"
                    elif self.admit(rel, forced=True):
                        status, detail = "challenged", rel.key()
                    else:
                        status, detail = "known", rel.key()
                except Exception as exc:
                    status, detail = "error", str(exc)[:200]
                c.execute("UPDATE requests SET status=?, detail=? WHERE id=?", (status, detail, rid))
                c.commit()
                n += 1
        finally:
            c.close()
        return n

    # ---------- challenges ----------
    async def ask(self, ch: Challenge, body: bytes, m: Peer) -> None:
        url = f"http://{m.axon}/v1/challenge"
        slot = self.slots.setdefault(m.hotkey, asyncio.Semaphore(MINER_SLOTS))
        sent = time.time_ns()
        try:
            async with asyncio.timeout(max(0.5, (ch.deadline_ns - sent) / NS)):   # total, not per read
                async with slot:
                    sent = time.time_ns()
                    r = await self.post_capped(url, body, m.hotkey)
            traffic.METER.add("miners", rx=len(r.content), tx=len(body), n=1)
            received = time.time_ns()
            if received > ch.deadline_ns:
                raise ValueError("answer after deadline")
            if r.status_code != 200:
                raise ValueError(f"HTTP {r.status_code}: {r.text[:120]}")
            pred = Prediction.model_validate_json(r.content)
            if pred.challenge_id != ch.challenge_id or pred.miner_hotkey != m.hotkey:
                raise ValueError("answer not bound to this challenge/miner")
            verify_prediction(pred, validator_hotkey=self.hotkey)
        except (httpx.HTTPError, ValueError, SignatureError, asyncio.TimeoutError) as exc:
            self.store.x("INSERT INTO failures VALUES (?,?,?,?)", (ch.challenge_id, m.hotkey, f"{type(exc).__name__}: {exc}"[:300], time.time_ns()))
            return
        latency = (received - sent) // 1_000_000
        e = self.ledger.append("prediction", prediction_body(pred=pred, validator_hotkey=self.hotkey,
                                                             received_ns=received, latency_ms=latency), ts_ns=received)
        self.store.x("INSERT OR IGNORE INTO answers VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (ch.challenge_id, m.hotkey, m.uid, pred.probability_malicious, int(pred.abstain), received, latency,
                      pred.model, json.dumps([ev.model_dump() for ev in pred.evidence]), e.seq))

    async def post_capped(self, url: str, body: bytes, hotkey: str) -> httpx.Response:
        """POST to a miner, reading at most MAX_ANSWER_BYTES of whatever it sends back."""
        async with self.http.stream("POST", url, content=body,
                                    headers={"content-type": "application/json", "accept-encoding": "identity"},
                                    auth=HotkeyAuth(self.wallet, hotkey), timeout=None) as r:
            data = bytearray()
            async for chunk in r.aiter_raw():
                data += chunk
                if len(data) > MAX_ANSWER_BYTES:
                    raise ValueError("answer larger than 64 KiB")
            return httpx.Response(r.status_code, content=bytes(data))

    def void(self, challenge_id: str, reason: str) -> None:
        """A challenge cut short by sleep or a restart is not scored, for anyone. The ledger records it."""
        self.ledger.append("void", {"challenge_id": challenge_id, "reason": reason})
        self.store.x("UPDATE challenges SET answers=-2 WHERE challenge_id=?", (challenge_id,))
        log.warning("challenge %s voided: %s", challenge_id[:12], reason)

    def resume(self) -> None:
        """Pick up after a stop: void challenges that never finished and requeue unsent ones."""
        for c in self.store.rows("SELECT challenge_id FROM challenges WHERE answers=-1"):
            self.void(c["challenge_id"], "validator stopped before the deadline")
        self.store.x("UPDATE schedule SET done=0 WHERE done=2")

    async def issue(self, item_key: str, stage: int) -> None:
        row = self.store.one("SELECT release, label, source FROM items WHERE key=?", (item_key,))
        self.store.x("UPDATE schedule SET done=1 WHERE item_key=? AND stage=?", (item_key, stage))
        # one found late was marked benign at 12 hours; its first look is still due, unless it was named malicious
        if not row or row["label"] == 1 or (row["label"] is not None and row["source"] != "catchup"):
            return
        rel = Release.model_validate_json(row["release"])
        if row["source"] != "synthetic" and self.advisories.lookup(rel.ecosystem, rel.name, rel.version):
            traffic.METER.count("challenges_skipped_advisory_known")
            return          # its answer is public already; label_pass records the label
        sealed = None
        if row["source"] == "synthetic":
            s = self.store.one("SELECT commitment, artifact_sha256 FROM sealed WHERE item_key=?", (item_key,))
            sealed = Sealed(commitment=s["commitment"], artifact_sha256=s["artifact_sha256"],
                            artifact_port=self.cfg.artifact_port)
        ch = Challenge.make(netuid=self.cfg.netuid, validator_hotkey=self.hotkey, release=rel, stage=stage,
                            window_s=self.cfg.window_s, synthetic=sealed)
        targets = self.miners()
        e = self.ledger.append("challenge", {"challenge": json.loads(ch.model_dump_json()),
                                             "asked": sorted(t.hotkey for t in targets)}, ts_ns=ch.issued_at_ns)
        self.store.x("INSERT INTO challenges VALUES (?,?,?,?,?,?,?,?)",
                     (ch.challenge_id, item_key, stage, ch.issued_at_ns, ch.deadline_ns, e.seq, len(targets), -1))
        body = ch.model_dump_json().encode()
        wall, steady = time.time(), time.monotonic()
        await asyncio.gather(*(self.ask(ch, body, m) for m in targets))
        slept = (time.time() - wall) - (time.monotonic() - steady)
        if slept > 10 or time.time() - wall > self.cfg.window_s + 30:
            self.void(ch.challenge_id, "the machine was suspended during the window")
            return
        n = self.store.one("SELECT COUNT(*) c FROM answers WHERE challenge_id=?", (ch.challenge_id,))["c"]
        self.store.x("UPDATE challenges SET answers=? WHERE challenge_id=?", (n, ch.challenge_id))
        log.info("challenge %s stage %d: %d/%d answered", item_key, stage, n, len(targets))

    # ---------- labels ----------
    def label_pass(self) -> int:
        started = time.time_ns()
        try:
            if not self.cfg.offline:
                osv_sync(self.advisories, lookback_hours=self.cfg.seed_osv_hours)
                self.store.put("osv_synced_ns", started)
        except Exception as exc:
            log.warning("osv sync failed: %s", exc)
        now = time.time_ns()
        n = 0
        for it in self.store.rows("SELECT key, ecosystem, name, version, published_ns FROM items "
                                  "WHERE label IS NULL AND source != 'synthetic' AND NOT (source = 'catchup' AND key IN "
                                  "(SELECT item_key FROM schedule WHERE done IN (0, 2)))"):   # synthetic are sealed, not looked up; a late find is labelled after its look
            lab = self.labeler.label(ecosystem=it["ecosystem"], name=it["name"], version=it["version"],
                                     published_ns=it["published_ns"], now_ns=now)
            if lab.label is None:
                continue
            e = self.ledger.append("label", {"key": it["key"], "label": lab.label, "label_ns": lab.label_ns,
                                             "sources": lab.sources})
            self.store.x("UPDATE items SET label=?, label_ns=?, label_sources=?, labelled_at_ns=? WHERE key=?",
                         (lab.label, lab.label_ns, json.dumps(lab.sources), e.ts_ns, it["key"]))
            self.store.x("UPDATE schedule SET done=1 WHERE item_key=?", (it["key"],))
            n += 1
        return n + settlement.update_waiting_labels(self.store, self.ledger, self.final_labeler, final_s=self.cfg.final_s)

    # ---------- rounds ----------
    def maybe_close_round(self) -> Optional[int]:
        """Provisional scoring of releases that are past the provisional window."""
        uid_of = {p.hotkey: p.uid for p in self.peers}
        rid = settlement.close_round(self.store, self.ledger, self.params, uid_of=uid_of, owner_uid=self.owner_uid,
                                     provisional_s=self.cfg.maturity_s)
        sealed = settlement.close_round(self.store, self.ledger, self.synthetic_params, uid_of=uid_of,
                                        owner_uid=self.owner_uid, provisional_s=0, pool="synthetic")
        return sealed or rid

    # ---------- synthetic challenges ----------
    def make_synthetic(self) -> None:
        """The generator is the first thing to give way to the day's budget: it stops at a share of the pace line
        that real releases are still allowed to pass."""
        if not getattr(self.cfg, "demo", False) and (self.traffic.state() != "ok" or not self.traffic.pace_allows(share=SYNTHETIC_PACE)):
            traffic.METER.count("synthetic_not_made_for_budget")
            return
        if self.miners():
            self.synthetic.make()

    def reveal_synthetic(self) -> None:
        self.synthetic.reveal()

    def settle_pass(self) -> list[int]:
        """Final scoring of rounds whose releases are all past the final window."""
        return settlement.settle_rounds(self.store, self.ledger, self.final_labeler, self.params,
                                        final_s=self.cfg.final_s, synced_ns=self.store.get("osv_synced_ns", 0))

    def gate_pass(self) -> None:
        """Who passes the real-world gate, evaluated once a day."""
        if time.time_ns() - self.store.get("gate_at_ns", 0) >= self.cfg.gate_every_s * NS:
            gating.evaluate(self.store, self.ledger, self.params, provisional_s=self.cfg.maturity_s,
                            labeler=self.final_labeler,
                            progress=lambda: self.busy.__setitem__("gate", time.monotonic()))     # slow, not stuck

    # ---------- chain writes ----------
    def set_weights(self) -> None:
        uid_of = {p.hotkey: p.uid for p in self.peers}
        w = settlement.current_weights(self.store, self.params, uid_of, self.owner_uid)
        uids = sorted(w)
        vals = [w[u] for u in uids]
        try:
            self.chain(lambda sub: execute(sub, bt.SetWeights(self.cfg.netuid, uids=uids, weights=vals), self.wallet, "set weights"))
            ok, detail = 1, ""
            log.info("weights set: %s", {u: round(v, 4) for u, v in w.items()})
        except Exception as exc:
            ok, detail = 0, str(exc)[:300]
            log.warning("set weights failed: %s", detail)
        self.store.x("INSERT INTO weight_sets VALUES (?,?,?,?,?)", (time.time_ns(), None, json.dumps({str(k): v for k, v in w.items()}), ok, detail))

    def sign_head(self) -> tuple[int, str]:
        """Sign the newest entry that can be published: nothing past a challenge still open."""
        seq, h = self.ledger.head()
        opened = self.store.one(OPEN_SEQ_SQL, (time.time_ns() - SEAL_MARGIN_NS,))["seq"]
        if opened is not None and opened < seq:
            seq, h = opened, self.ledger.get(opened).hash
        sig = "0x" + bytes(self.wallet.hotkey.sign(head_message(seq, h))).hex()
        self.store.put("head", {"seq": seq, "hash": h, "signature": sig, "validator": self.hotkey, "at_ns": time.time_ns()})
        return seq, h

    def anchor(self) -> None:
        from bittensor.intents.commitments import commitment_info
        seq, h = self.sign_head()
        if seq < 0:
            return
        info, _ = commitment_info(f"wardmoth/1 {seq} {h}")
        try:
            call = bt.calls.Commitments.set_commitment(self.cfg.netuid, info)
            r = self.chain(lambda sub: sub.submit_call(call, self.wallet, signer="hotkey", shielded=False))
            ok = int(bool(getattr(r, "success", True)))
            detail = "" if ok else str(getattr(r, "error", ""))[:300]
        except Exception as exc:
            ok, detail = 0, str(exc)[:300]
        self.store.x("INSERT INTO anchors VALUES (?,?,?,?,?)", (time.time_ns(), seq, h, ok, detail))
        log.info("ledger head %d %s… anchored=%s %s", seq, h[:12], bool(ok), detail)

    def log_traffic(self) -> None:
        """Once a minute: fold the byte counts into the day's totals, and once an hour write them to ``traffic.jsonl``."""
        if self.traffic.kernel is None and self._link is not None:
            from urllib.parse import urlsplit
            self.traffic.kernel = traffic.Kernel(urlsplit(self._link.endpoints[0]).hostname)
        self.traffic.sample()

    def log_network(self) -> None:
        """One line a minute in ``network.jsonl``: how long the lookup and the connection took."""
        if self._link is None:
            return                                  # the chain client, and so its endpoint, is not set up yet
        at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        line = {"at": at, **netprobe.probe(self._link.endpoints[0])}
        with open(Path(self.cfg.data_dir) / "network.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")

    # ---------- loops ----------
    async def every(self, seconds: float, fn, name: str, first_delay: float = 0) -> None:
        await asyncio.sleep(first_delay)
        while True:
            self.busy[name] = time.monotonic()
            try:
                await asyncio.to_thread(fn)
            except ChainUnreachable as exc:          # backing off: the failure that started it was logged
                log.info("%s waits: %s", name, exc)
            except Exception:
                log.exception("%s loop failed", name)
            self.busy.pop(name, None)
            await asyncio.sleep(seconds)

    def stuck(self, now: float) -> Optional[str]:
        return next((n for n, since in list(self.busy.items()) if now - since > STUCK_AFTER_S.get(n, 900)), None)

    def watchdog(self) -> None:
        while True:
            time.sleep(10)
            name = self.stuck(time.monotonic())
            if name:
                log.critical("%s loop has not returned for %ds; exiting so the supervisor restarts the validator",
                             name, STUCK_AFTER_S.get(name, 900))
                logging.shutdown()
                os._exit(70)

    async def heartbeat(self) -> None:
        path = self.cfg.data_dir / "heartbeat"
        while True:                      # stops updating if the event loop itself freezes
            path.write_text(str(int(time.time())))
            await asyncio.sleep(10)

    def take_due(self, now_ns: int, room: int) -> list:
        """Claim up to ``room`` due challenges. After a pause (sleep, outage) the queue holds hours of
        them: registry releases that are badly overdue are dropped, so nobody is charged for missing
        a flood. Synthetic challenges keep, since their labels stay sealed until they are asked."""
        dropped = self.store.db.execute(
            "UPDATE schedule SET done=1 WHERE done=0 AND due_ns<? AND item_key IN "
            "(SELECT key FROM items WHERE source != 'synthetic')", (now_ns - LATE_AFTER_S * NS,)).rowcount
        if dropped > 0:
            log.warning("dropped %d challenges more than %d minutes overdue", dropped, LATE_AFTER_S // 60)
        if room <= 0:
            return []
        due = self.store.rows("SELECT item_key, stage FROM schedule WHERE done=0 AND due_ns<=? ORDER BY due_ns LIMIT ?",
                              (now_ns, room))
        for d in due:
            self.store.x("UPDATE schedule SET done=2 WHERE item_key=? AND stage=?", (d["item_key"], d["stage"]))
        return due

    async def challenge_loop(self) -> None:
        running: set[asyncio.Task] = set()
        while True:
            for d in self.take_due(time.time_ns(), MAX_OPEN - len(running)):
                t = asyncio.create_task(self.issue(d["item_key"], d["stage"]))
                running.add(t)
                t.add_done_callback(running.discard)
            await asyncio.sleep(1)

    async def run(self) -> None:
        threading.Thread(target=self.watchdog, name="watchdog", daemon=True).start()
        beat = asyncio.create_task(self.heartbeat())
        await asyncio.to_thread(self.resume)
        await asyncio.to_thread(self.first_peers)
        log.info("validator %s on netuid %d; %d miners serving", self.hotkey, self.cfg.netuid, len(self.miners()))
        more = []
        if self.synthetic:
            synthetic.serve_artifacts(self.synthetic.dir, self.cfg.artifact_host, self.cfg.artifact_port)
            more = [self.every(3600 / self.cfg.synthetic_per_hour, self.make_synthetic, "synthetic", 5 if getattr(self.cfg, "demo", False) else 60),
                    self.every(10, self.reveal_synthetic, "reveal", 20)]
        if not self.store.get("inert_backlog_done"):
            more.append(asyncio.to_thread(self.exclude_inert_backlog))
        await asyncio.gather(
            *more,
            beat,
            self.every(60, self.refresh_peers, "metagraph", 60),
            self.every(10, self.poll_feeds, "feed"),
            self.every(20, self.catch_up_pass, "catchup", 30),
            self.every(3, self.drain_requests, "requests"),
            self.challenge_loop(),
            self.every(120, self.label_pass, "label", 5),
            self.every(60, self.maybe_close_round, "rounds", 30),
            self.every(300, self.settle_pass, "settlement", 45),
            self.every(300, self.gate_pass, "gate", 40),
            self.every(self.cfg.weights_every_s, self.set_weights, "weights", 90),
            self.every(self.cfg.anchor_every_s, self.anchor, "anchor", 20),
            self.every(30, self.sign_head, "head", 35),
            self.every(60, self.log_network, "network", 15),
            self.every(60, self.log_traffic, "traffic", 20),
        )


def main() -> None:
    ap = argparse.ArgumentParser(description="Wardmoth validator")
    ap.add_argument("--wallet-name", required=True)
    ap.add_argument("--wallet-path", default=os.path.expanduser("~/.bittensor/wallets"))
    ap.add_argument("--hotkey", default="default")
    ap.add_argument("--endpoint", default="ws://127.0.0.1:9944")
    ap.add_argument("--netuid", type=int, required=True)
    ap.add_argument("--data-dir", default=os.path.expanduser("~/.wardmoth/validator"))
    ap.add_argument("--provisional-hours", "--maturity-hours", dest="maturity_hours", type=float,
                    default=PROVISIONAL_HOURS, help="age at which a release is scored provisionally")
    ap.add_argument("--final-hours", type=float, default=FINAL_HOURS, help="age at which it is settled for good")
    ap.add_argument("--window-s", type=float, default=60)
    ap.add_argument("--stages", default="0,1800,14400,86400", help="stage offsets in seconds")
    ap.add_argument("--max-per-min", type=int, default=6)
    ap.add_argument("--update-sample", type=float, default=0.05, help="share of npm updates taken at random, when --update-selection is random")
    ap.add_argument("--update-selection", choices=("young", "random"), default="young",
                    help="young: updates to young unscoped packages (feed/selection.py) and --blind-sample of the others")
    ap.add_argument("--blind-sample", type=float, default=selection.BLIND_SHARE, help="share of the other updates taken at random")
    ap.add_argument("--catch-up-hours", type=float, default=selection.CATCH_UP_HOURS,
                    help="after a stop, look at the first releases published this long ago (0: off)")
    ap.add_argument("--max-update-mb", type=float, default=3, help="largest unpacked size of an update that is downloaded")
    ap.add_argument("--daily-mb", type=float, default=1000, help="most megabytes taken from the network in a UTC day (0: no limit)")
    ap.add_argument("--ecosystems", default="npm,PyPI")
    ap.add_argument("--weights-every", type=float, default=1500)
    ap.add_argument("--gate-every-hours", type=float, default=24, help="how often the real-world gate is evaluated")
    ap.add_argument("--anchor-every", type=float, default=3600)
    ap.add_argument("--round-min-items", type=int, default=50)
    ap.add_argument("--round-min-positives", type=int, default=3)
    ap.add_argument("--synthetic-per-hour", type=float, default=0, help="mutation challenges per hour (0: off)")
    ap.add_argument("--synthetic-round-items", type=int, default=40)
    ap.add_argument("--synthetic-round-positives", type=int, default=10)
    ap.add_argument("--artifact-port", type=int, default=8300)
    ap.add_argument("--private-catalog", default=None, help="JSON file of templates kept out of the repository")
    ap.add_argument("--demo", action="store_true",
                    help="with --offline: make the synthetic challenges from the bundled demo corpus (subnet/synthetic/demo.py), no network")
    ap.add_argument("--offline", action="store_true",
                    help="read nothing from the internet: no registry feeds, no advisory sync, no synthetic challenges")
    a = ap.parse_args()
    if a.offline:
        a.ecosystems, a.catch_up_hours = "", 0
        a.synthetic_per_hour = a.synthetic_per_hour if a.demo else 0
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    cfg = Config(a.endpoint, a.netuid, a.wallet_name, a.wallet_path, a.hotkey, Path(a.data_dir),
                 maturity_s=a.maturity_hours * 3600, final_s=a.final_hours * 3600, window_s=a.window_s,
                 stages_s=tuple(float(x) for x in a.stages.split(",")), max_per_min=a.max_per_min,
                 update_sample=a.update_sample, update_selection=a.update_selection, blind_sample=a.blind_sample,
                 catch_up_hours=a.catch_up_hours, daily_bytes=int(a.daily_mb * 1_000_000), max_update_unpacked=int(a.max_update_mb * 1_000_000), ecosystems=tuple(e for e in a.ecosystems.split(",") if e),
                 weights_every_s=a.weights_every, gate_every_s=a.gate_every_hours * 3600, anchor_every_s=a.anchor_every,
                 round_min_items=a.round_min_items, round_min_positives=a.round_min_positives,
                 synthetic_per_hour=a.synthetic_per_hour, synthetic_round_items=a.synthetic_round_items,
                 synthetic_round_positives=a.synthetic_round_positives, artifact_port=a.artifact_port,
                 private_catalog=Path(a.private_catalog) if a.private_catalog else None, offline=a.offline, demo=a.demo)
    asyncio.run(Validator(cfg).run())


if __name__ == "__main__":
    main()
