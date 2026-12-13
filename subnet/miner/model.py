"""A small, inspectable model: L2-regularised logistic regression on the static features.

No numpy, no pickles: weights live in a JSON file anyone can read, and every
prediction can be explained as a sum of per-feature contributions.

Calibration for the live stream: the model is trained on a class mix that is
far richer in malware than a registry feed. Bayes' rule says a well-calibrated
model moves to a new base rate by shifting its log-odds by
logit(pi_live) - logit(pi_train); ``predict`` applies that shift, so the
probability a miner reports is meant for the stream it is actually scoring.
"""
from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .features import FEATURES

DEFAULT_PATH = Path(__file__).parent / "data" / "model.json"


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def _logit(p: float) -> float:
    p = min(1 - 1e-9, max(1e-9, p))
    return math.log(p / (1 - p))


Z_CLIP = 4.0   # standardised features are clipped: a rare feature with a tiny training spread must not dominate


def _clip(z: float) -> float:
    return max(-Z_CLIP, min(Z_CLIP, z))


@dataclass
class Model:
    features: list[str]
    mean: list[float]
    std: list[float]
    weights: list[float]
    bias: float
    train_prior: float
    live_prior: float
    meta: dict

    def _z(self, f: dict) -> list[float]:
        return [_clip((f.get(k, 0.0) - m) / s) for k, m, s in zip(self.features, self.mean, self.std)]

    def score(self, f: dict) -> float:
        """Log-odds under the training mix."""
        return self.bias + sum(w * x for w, x in zip(self.weights, self._z(f)))

    def predict(self, f: dict, prior: Optional[float] = None) -> float:
        prior = self.live_prior if prior is None else prior
        return _sigmoid(self.score(f) + _logit(prior) - _logit(self.train_prior))

    def explain(self, f: dict, top: int = 6) -> list[tuple[str, float]]:
        contrib = [(k, w * x) for k, w, x in zip(self.features, self.weights, self._z(f))]
        return sorted((c for c in contrib if abs(c[1]) > 0.05), key=lambda c: -abs(c[1]))[:top]

    def to_json(self) -> dict:
        return {"features": self.features, "mean": self.mean, "std": self.std, "weights": self.weights,
                "bias": self.bias, "train_prior": self.train_prior, "live_prior": self.live_prior, "meta": self.meta}

    def save(self, path: Path = DEFAULT_PATH) -> None:
        path.write_text(json.dumps(self.to_json(), indent=1))

    @classmethod
    def load(cls, path: Path = DEFAULT_PATH) -> "Model":
        d = json.loads(Path(path).read_text())
        return cls(**d)


def fit(X: list[dict], y: list[int], *, l2: float = 1.0, epochs: int = 400, lr: float = 0.1,
        live_prior: float = 0.01, seed: int = 0, class_balance: bool = True, features: Optional[list] = None,
        toward: Optional[dict] = None, binary: tuple = (), nonneg: tuple = ()) -> Model:
    """Full-batch gradient descent with Nesterov momentum on standardised features.

    ``binary`` features are left as 0/1, so their weight is the log-odds their presence adds.
    ``toward`` gives starting weights the L2 penalty pulls back to (zero otherwise), and ``nonneg``
    features can never lower the score."""
    feats = list(features or FEATURES)
    anchor = [(toward or {}).get(k, 0.0) for k in feats]
    n, d = len(X), len(feats)
    cols = [[x.get(k, 0.0) for x in X] for k in feats]
    mean = [sum(c) / n for c in cols]
    std = [max(1e-3, math.sqrt(sum((v - m) ** 2 for v in c) / n)) for c, m in zip(cols, mean)]
    mean = [0.0 if k in binary else m for k, m in zip(feats, mean)]
    std = [1.0 if k in binary else s for k, s in zip(feats, std)]
    floor = [0.0 if k in nonneg else -math.inf for k in feats]
    Z = [[_clip((cols[j][i] - mean[j]) / std[j]) for j in range(d)] for i in range(n)]
    pos = sum(y)
    sw = [1.0] * n
    if class_balance and 0 < pos < n:
        wp, wn = n / (2 * pos), n / (2 * (n - pos))
        sw = [wp if t else wn for t in y]
    train_prior = 0.5 if class_balance else pos / n
    rnd = random.Random(seed)
    w = [a + rnd.gauss(0, 0.01) for a in anchor]
    b = _logit(train_prior)
    vw, vb = [0.0] * d, 0.0
    mu = 0.9
    total_w = sum(sw)
    for _ in range(epochs):
        lw = [wi + mu * v for wi, v in zip(w, vw)]
        lb = b + mu * vb
        gw, gb = [0.0] * d, 0.0
        for zi, yi, si in zip(Z, y, sw):
            p = _sigmoid(lb + sum(a * c for a, c in zip(lw, zi)))
            e = si * (p - yi)
            gb += e
            for j in range(d):
                gw[j] += e * zi[j]
        gw = [g / total_w + l2 * (wj - a) / n for g, wj, a in zip(gw, lw, anchor)]
        gb /= total_w
        vw = [mu * v - lr * g for v, g in zip(vw, gw)]
        vb = mu * vb - lr * gb
        w = [max(low, wi + v) for wi, v, low in zip(w, vw, floor)]
        b += vb
    return Model(feats, mean, std, w, b, train_prior, live_prior, {})
