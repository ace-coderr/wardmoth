"""The honest miner: static analysis + the trained model, with evidence."""
from __future__ import annotations

import os
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Optional

import httpx

from feeds.inert import REASON
from subnet.protocol.models import Challenge, Evidence

from .analyze import analyse
from .capability import DESCRIBE
from .model import DEFAULT_PATH, Model
from .server import Decision

SYNTHETIC_PRIOR = 0.5
INERT_P = 0.001             # nothing in the package can run (feeds/inert.py)
SYNTHETIC_PATH = DEFAULT_PATH.with_name("model_synthetic.json")
# detector -> (model for synthetic challenges, its answer tag). Registry releases are read by v1 whichever
# is chosen: on real held-out releases the capability model scored below it (docs/DETECTOR.md).
DETECTORS = {"v1": (SYNTHETIC_PATH, "wardmoth-static-lr"),
             "v2": (DEFAULT_PATH.with_name("model_synthetic_v2.json"), "wardmoth-capability-v2")}
DEFAULT_DETECTOR = "v2"

LABELS = {
    "n_typo": "name is one edit away from a popular package",
    "n_impersonate": "name extends a popular package name",
    "n_popular": "established popular package",
    "m_first_publish": "first ever release of this name",
    "m_install_hooks": "runs an install-time script",
    "m_hook_runs_code": "install hook invokes an interpreter or downloader",
    "m_high_first_version": "first release jumps straight to a high version",
    "m_major_jump": "major version jumped by 2 or more",
    "m_no_repo": "no source repository linked",
    "m_provenance": "has registry provenance attestation",
    "m_log_versions": "release history length",
    "m_log_age_days": "project age",
    "c_unanalysed": "artifact could not be analysed",
}


class HonestStrategy:
    name = "wardmoth-static-lr"

    def __init__(self, model_path: Optional[str] = None, prior: Optional[str] = None, detector: Optional[str] = None):
        self.detector = detector or os.environ.get("WARDMOTH_DETECTOR") or DEFAULT_DETECTOR
        synthetic, tag = DETECTORS[self.detector]
        self.model = Model.load(Path(model_path) if model_path else DEFAULT_PATH)
        # synthetic challenges are a different population (half malicious, origin fields blanked), so
        # they get their own weights, trained on variants of the public templates only
        self.synthetic_model = Model.load(synthetic) if synthetic.exists() else self.model
        self.prior = float(prior) if prior else None
        self.client = httpx.Client(follow_redirects=False)
        self._cache: OrderedDict[str, Decision] = OrderedDict()
        self._lock = threading.Lock()
        self._busy: dict[str, threading.Lock] = {}      # one analysis per release, however many ask
        self._slots = threading.Semaphore(2)            # archives in memory at once: keeps RAM bounded
        self.name = f"wardmoth-static-lr/{self.model.meta.get('trained_on', '?')}@{self.model.live_prior:g}"   # the prior its odds are shifted to
        self.synthetic_name = f"{tag}/{self.synthetic_model.meta.get('trained_on', '?')}" if self.detector != "v1" else self.name

    def assess(self, release, artifact: Optional[tuple[str, str]] = None) -> Decision:
        a = analyse(release, self.client, artifact, self.detector if artifact else "v1")
        name = self.synthetic_name if artifact else self.name
        if a.inert:          # whatever its name and age suggest, installing it runs nothing
            return Decision(probability=INERT_P, evidence=[Evidence(signal="no_executable_code", detail=REASON)], model=name)
        model = self.synthetic_model if artifact else self.model
        # synthetic challenges are half malicious by construction; the live feed is nearly all benign
        p = model.predict(a.features, SYNTHETIC_PRIOR if artifact else self.prior)
        ev: list[Evidence] = []
        for k, c in model.explain(a.features, top=5):
            ev.append(Evidence(signal=k, detail=(DESCRIBE.get(k) or LABELS.get(k, k.replace("_", " ")))[:240], weight=round(max(-50.0, min(50.0, c)), 3)))
        if a.squat_target:
            ev.append(Evidence(signal="lookalike_of", detail=a.squat_target[:240]))
        for sig, det in a.hits[: 12 - len(ev)]:
            ev.append(Evidence(signal=sig, detail=det[:240]))
        if a.error:
            ev.append(Evidence(signal="analysis_error", detail=a.error[:240]))
        return Decision(probability=p, evidence=ev[:12], model=name)

    def decide(self, challenge: Challenge, budget_s: float) -> Decision:
        key = challenge.release.key()
        artifact = None
        if challenge.synthetic:
            artifact = (f"{challenge._artifact_base}/v1/artifacts/{challenge.synthetic.artifact_sha256}",
                        challenge.synthetic.artifact_sha256)
            key = f"{key}#{challenge.synthetic.artifact_sha256}"
        with self._lock:
            if key in self._cache:
                return self._cache[key]
            busy = self._busy.setdefault(key, threading.Lock())
        with busy:
            with self._lock:
                if key in self._cache:
                    return self._cache[key]
            with self._slots:
                d = self.assess(challenge.release, artifact)
            with self._lock:
                self._cache[key] = d
                while len(self._cache) > 5000:
                    self._cache.popitem(last=False)
                self._busy.pop(key, None)
        return d
