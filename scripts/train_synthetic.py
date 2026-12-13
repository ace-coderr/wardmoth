"""Train the honest miner's weights for synthetic challenges.

    python -m scripts.train_synthetic --db <a validator.sqlite> --n 500

Uses only the public templates, on the half of the base releases that scripts/measure_synthetic.py
never measures with. This is what any miner can do with the published generator; the private
templates stay unseen.
"""
from __future__ import annotations

import argparse
import math
import sys
import time

from scripts.measure_synthetic import variants
from subnet.miner import analyze
from subnet.miner.honest import SYNTHETIC_PATH
from subnet.miner.model import fit
from subnet.scoring.rules import loss


def choose(X: list, y: list, template: list) -> tuple[float, float, float]:
    """Regularisation and confidence that do best on a template the model has not seen:
    hold out one public template at a time and score it with the subnet's own loss."""
    best = None
    for l2 in (2.0, 10.0, 30.0, 100.0):
        scores = []
        for name in sorted(set(template)):
            rest = [i for i, t in enumerate(template) if t != name]
            m = fit([X[i] for i in rest], [y[i] for i in rest], l2=l2, live_prior=0.5, epochs=250)
            scores += [(m.score(X[i]), y[i]) for i, t in enumerate(template) if t == name]
        for temperature in (0.1, 0.2, 0.35, 0.5, 0.75, 1.0):
            held = sum(loss(1 / (1 + math.exp(-max(-30.0, min(30.0, temperature * z)))), v) for z, v in scores) / len(scores)
            if best is None or held < best[2]:
                best = (l2, temperature, held)
    return best


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--n", type=int, default=500)
    ap.add_argument("--seed", type=int, default=11)
    a = ap.parse_args()
    store: dict[str, bytes] = {}
    analyze.fetch_artifact = lambda url, sha, client=None: store[sha]
    X, y, template = [], [], []
    for v, _ in variants(a.db, a.n, None, a.seed, part=0):
        store[v.sha256] = v.data
        X.append(analyze.analyse(v.release, None, ("memory", v.sha256)).features)
        y.append(v.label)
        template.append(v.template)
        store.clear()
    l2, t, held = choose(X, y, template)
    model = fit(X, y, l2=l2, live_prior=0.5)
    model.weights = [w * t for w in model.weights]      # train and live priors are both 0.5, so this is a
    model.bias *= t                                     # plain temperature on the log-odds
    model.meta = {"trained_on": "public-template variants", "rows": len(y), "malicious": sum(y), "l2": l2,
                  "temperature": t, "held_out_template_loss": round(held, 5), "at": time.strftime("%Y-%m-%d", time.gmtime())}
    print(f"leave-one-template-out: l2={l2}, temperature={t}, loss {held:.5f} (a constant 50% scores "
          f"{sum(loss(0.5, v) for v in y) / len(y):.5f}; lower is better)")
    model.save(SYNTHETIC_PATH)
    right = sum((model.predict(x) >= 0.5) == bool(t) for x, t in zip(X, y))
    print(f"trained on {len(y)} variants ({sum(y)} malicious); {right / len(y):.0%} right on its own training set")
    return 0


if __name__ == "__main__":
    sys.exit(main())
