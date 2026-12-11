import math

from subnet.miner.model import Model, Z_CLIP, fit
from subnet.miner.features import FEATURES


def _row(**kw):
    r = {k: 0.0 for k in FEATURES}
    r.update(kw)
    return r


def test_rare_feature_cannot_dominate_the_score():
    # a feature that is almost always zero in training has a tiny spread; a live value must not explode
    X = [_row(c_proc=1.0 if i == 0 else 0.0, m_install_hooks=float(i % 2)) for i in range(200)]
    y = [i % 2 for i in range(200)]
    m = fit(X, y, epochs=50)
    wild = _row(c_proc=1e6, c_log_bytes=1e9)
    contrib = dict(m.explain(wild, top=len(FEATURES)))
    bound = max(abs(w) for w in m.weights) * Z_CLIP
    assert all(abs(c) <= bound + 1e-9 for c in contrib.values())
    p = m.predict(wild)
    assert 0.0 <= p <= 1.0 and not math.isnan(p)


def test_model_json_roundtrip(tmp_path):
    m = fit([_row(m_install_hooks=float(i % 2)) for i in range(40)], [i % 2 for i in range(40)], epochs=20)
    path = tmp_path / "m.json"
    m.save(path)
    m2 = Model.load(path)
    f = _row(m_install_hooks=1.0)
    assert abs(m.predict(f) - m2.predict(f)) < 1e-12
