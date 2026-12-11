"""The scoring rule: a strictly proper, asymmetric Beta-weighted score.

Loss for forecast p in (0, 1) and outcome y in {0, 1}, with beta >= 1:

    L1(p) = (1 - p)^(beta+1) / (beta+1)                                  if y = 1 (missed malware)
    L0(p) = 1/beta - 1/(beta+1) - (1-p)^beta/beta + (1-p)^(beta+1)/(beta+1)   if y = 0 (false alarm)

It is the Schervish mixture of cost-weighted 0/1 losses with weight
w(c) = (1 - c)^(beta - 1) over decision thresholds c, i.e.
L1(p) = int_p^1 (1-c) w(c) dc and L0(p) = int_0^p c w(c) dc.

* Strictly proper: d/dp [q L1 + (1-q) L0] = w(p) (p - q), so the expected loss
  is minimised only at p = q. Reporting your true belief is optimal; neither
  inflating nor shading a probability can pay.
* Asymmetric: the worst miss costs L1(0) = 1/(beta+1); the worst false alarm
  costs L0(1) = 1/(beta(beta+1)). Their ratio is exactly beta, so beta = 4
  means a confident miss of real malware costs 4x a confident false alarm.
* beta = 1 is half the Brier score (the symmetric special case).

Class-weighted Brier would also punish misses harder, but it is improper:
it pays miners to report inflated probabilities. This rule does not.
"""
from __future__ import annotations

import math

EPS = 1e-6


def clip(p: float) -> float:
    return min(1.0 - EPS, max(EPS, p))


def loss(p: float, y: int, beta: float = 4.0) -> float:
    p = clip(p)
    q = 1.0 - p
    if y == 1:
        return q ** (beta + 1) / (beta + 1)
    return 1.0 / beta - 1.0 / (beta + 1) - q ** beta / beta + q ** (beta + 1) / (beta + 1)


def expected_loss(p: float, q: float, beta: float = 4.0) -> float:
    return q * loss(p, 1, beta) + (1 - q) * loss(p, 0, beta)


def logit(p: float) -> float:
    p = clip(p)
    return math.log(p / (1.0 - p))
