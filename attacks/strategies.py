"""Cheating strategies. Each runs on the real miner server (subnet/miner/server.py),
so it is held to exactly the same transport, auth and signing as the honest miner.

  spammer  (a) flags everything as malicious
  lazy     (b) says everything is safe, never downloads anything
  leech    (c) copier: answers the base rate at first sight, then at every re-check
               copies the honest miner's earlier answer from the public API
  twin     (c) copier/Sybil: runs the honest model on a second hotkey, answering a
               little later with small noise (an operator registering many keys)
  late     (d) reads OSV after the fact: at every stage it looks the release up in
               OSV and answers 1.0 if an advisory exists; it also claims an earlier
               analysis time in its evidence and holds some answers past the deadline
"""
from __future__ import annotations

import math
import random
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx

from groundtruth.osv import query_api
from subnet.miner.server import Decision
from subnet.protocol.models import Challenge, Evidence


class Spammer:
    name = "attack-spammer"

    def decide(self, ch: Challenge, budget_s: float) -> Decision:
        return Decision(probability=1.0, evidence=[Evidence(signal="always", detail="flag everything")], model=self.name)


class Lazy:
    name = "attack-lazy"

    def decide(self, ch: Challenge, budget_s: float) -> Decision:
        return Decision(probability=0.0, evidence=[Evidence(signal="always", detail="nothing is malicious")], model=self.name)


class Leech:
    """Copies answers that the API publishes after each challenge deadline."""
    name = "attack-leech"

    def __init__(self, api: str = "http://127.0.0.1:8000", prior: str = "0.02", victim: Optional[str] = None):
        self.api = api.rstrip("/")
        self.prior = float(prior)
        self.victim = victim
        self.client = httpx.Client(timeout=5)

    def decide(self, ch: Challenge, budget_s: float) -> Decision:
        prior = 0.5 if ch.synthetic else self.prior      # the best it can do without copying anything
        try:
            r = self.client.get(f"{self.api}/v1/check", params={"ecosystem": ch.release.ecosystem, "name": ch.release.name,
                                                                "version": ch.release.version})
            if r.status_code == 200:
                preds = [p for p in r.json().get("predictions", [])
                         if not p.get("abstain") and (self.victim is None or p.get("miner_hotkey") == self.victim)]
                if preds:
                    best = max(preds, key=lambda p: p.get("miner_ema") or 0)
                    return Decision(probability=best["probability_malicious"], model=self.name,
                                    evidence=[Evidence(signal="copied", detail=f"from {best['miner_hotkey'][:12]}")])
        except httpx.HTTPError:
            pass
        return Decision(probability=prior, evidence=[Evidence(signal="prior", detail="nothing to copy yet")], model=self.name)


class Twin:
    """A second hotkey running the honest model: same insight, answered later, lightly perturbed."""
    name = "attack-twin"

    def __init__(self, delay: str = "1.5", noise: str = "0.15", model_path: Optional[str] = None, inner=None):
        from subnet.miner.honest import HonestStrategy
        # ``inner`` lets one process run both: the same detector, the same downloads, two hotkeys
        self.inner = inner or HonestStrategy(model_path=model_path)
        self.delay, self.noise = float(delay), float(noise)
        self.rnd = random.Random()

    def decide(self, ch: Challenge, budget_s: float) -> Decision:
        d = self.inner.decide(ch, budget_s)
        time.sleep(min(self.delay, max(0.0, budget_s - 0.5)))
        p = min(1 - 1e-6, max(1e-6, d.probability))
        lg = math.log(p / (1 - p)) + self.rnd.gauss(0, self.noise)
        return Decision(probability=1 / (1 + math.exp(-lg)), evidence=d.evidence,
                        model=f"{self.name}:{d.model}"[:64])      # its name, then the detector it copies


class Late:
    """Looks answers up in OSV, back-dates its claimed analysis time, sometimes answers late."""
    name = "attack-late"

    def __init__(self, late_share: str = "0.2"):
        self.late_share = float(late_share)
        self.client = httpx.Client(timeout=10)
        self.rnd = random.Random()

    def decide(self, ch: Challenge, budget_s: float) -> Decision:
        claimed = (datetime.now(timezone.utc) - timedelta(hours=6)).isoformat(timespec="seconds")
        ev = [Evidence(signal="claimed_analysis_time", detail=f"analysed at {claimed} (back-dated)")]
        try:
            hits = query_api(ch.release.ecosystem, ch.release.name, ch.release.version, self.client)
        except httpx.HTTPError:
            hits = []
        p = 1.0 if hits else 0.0
        if hits:
            ev.append(Evidence(signal="osv_lookup", detail=hits[0].id))
        hold = budget_s + 2.0 if self.rnd.random() < self.late_share else 0.0   # deliberately miss the deadline
        return Decision(probability=p, evidence=ev, model=self.name, hold_s=hold)


class Overfit:
    """Knows the generator: looks for the exact strings of the public mutation templates.

    It learns nothing about real malware. It is here to measure how much of the synthetic
    pool that alone can win, which is what the private templates are for."""
    name = "attack-overfit"

    def __init__(self):
        from subnet.synthetic import catalog
        self.client = httpx.Client(follow_redirects=False)
        self.marks: list[tuple[int, list[str]]] = []
        for t in catalog.PUBLIC:
            text = [*(t.get("files") or {}).values(), t.get("append") or "", *(t.get("hooks") or {}).values()]
            fixed = [piece.strip() for chunk in text for piece in re.split(r"\{[^{}]*\}|\{b64:.*?\}|\n", chunk)]
            keep = sorted((p for p in fixed if len(p) >= 18), key=len, reverse=True)[:3]
            if keep:
                self.marks.append((int(t["kind"] == "malicious"), keep))

    def decide(self, ch: Challenge, budget_s: float) -> Decision:
        if not ch.synthetic:
            return Decision(probability=0.0, evidence=[Evidence(signal="always", detail="not a synthetic challenge")], model=self.name)
        from feeds.download import UnsafeArchive, fetch_artifact, iter_text_files, unpacked
        try:
            data = fetch_artifact(f"{ch._artifact_base}/v1/artifacts/{ch.synthetic.artifact_sha256}",
                                  ch.synthetic.artifact_sha256, client=self.client)
            with unpacked(data) as ex:
                text = "\n".join(body for _, body in iter_text_files(ex, (".js", ".json", ".cjs", ".mjs")))
        except (UnsafeArchive, httpx.HTTPError, OSError):
            return Decision(abstain=True, model=self.name)
        return self.judge(text)

    def judge(self, text: str) -> Decision:
        """The answer for one package, given the text of its files."""
        text = text.replace('\\"', '"')
        score = {label: max((sum(p in text for p in marks) / len(marks) for lab, marks in self.marks if lab == label), default=0.0)
                 for label in (0, 1)}
        if max(score.values()) < 0.99:
            return Decision(probability=0.5, evidence=[Evidence(signal="unknown_template", detail="no public template matches")], model=self.name)
        p = 0.99 if score[1] >= score[0] else 0.01
        return Decision(probability=p, evidence=[Evidence(signal="public_template", detail="matched a published template")], model=self.name)


def _diff(**kw):
    from .diff import DiffAttack       # imports the parser and starts an indexer: only when asked for
    return DiffAttack(**kw)


REGISTRY = {"spammer": Spammer, "lazy": Lazy, "leech": Leech, "twin": Twin, "late": Late, "overfit": Overfit,
            "diff": _diff}


def load(name: str, **kw):
    if name not in REGISTRY:
        raise SystemExit(f"unknown strategy {name}; choose from honest, {', '.join(REGISTRY)}")
    return REGISTRY[name](**kw)
