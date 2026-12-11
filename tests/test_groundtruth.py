from groundtruth.labeler import decide
from groundtruth.osv import normalise, parse_advisory, parse_ts, to_ns
from groundtruth.replay import ReplayItem, _labels, seal, verify_reveal
from subnet.protocol.models import Release

S = 1_000_000_000
DAY = 86400


def test_label_rules():
    pub = 1_000 * S
    # advisory inside the window -> malicious, timestamped at the advisory
    lab = decide(published_ns=pub, now_ns=pub + 3600 * S, maturity_s=7 * DAY, advisory_ns=[pub + 1800 * S], takedown_ns=None)
    assert lab.label == 1 and lab.label_ns == pub + 1800 * S
    # earliest public evidence wins
    lab = decide(published_ns=pub, now_ns=pub + 9 * DAY * S, maturity_s=7 * DAY,
                 advisory_ns=[pub + 5000 * S], takedown_ns=pub + 4000 * S)
    assert lab.label == 1 and lab.label_ns == pub + 4000 * S and "npm-security-holding" in lab.sources
    # nothing yet, window still open -> pending
    assert decide(published_ns=pub, now_ns=pub + DAY * S, maturity_s=7 * DAY, advisory_ns=[], takedown_ns=None).label is None
    # window closed, nothing found -> benign at the horizon
    lab = decide(published_ns=pub, now_ns=pub + 8 * DAY * S, maturity_s=7 * DAY, advisory_ns=[], takedown_ns=None)
    assert lab.label == 0 and lab.label_ns == pub + 7 * DAY * S
    # advisory after the window does not relabel
    lab = decide(published_ns=pub, now_ns=pub + 30 * DAY * S, maturity_s=7 * DAY, advisory_ns=[pub + 20 * DAY * S], takedown_ns=None)
    assert lab.label == 0


def test_parse_advisory_versions_and_ranges():
    doc = {"id": "MAL-1", "published": "2026-01-05T17:11:41Z", "modified": "2026-01-06T20:09:44.123456789Z",
           "affected": [{"package": {"ecosystem": "PyPI", "name": "Gz_Tensor.CLI"}, "versions": ["0.1.1"]},
                        {"package": {"ecosystem": "npm", "name": "x"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]},
                        {"package": {"ecosystem": "Go", "name": "y"}}],
           "database_specific": {"malicious-packages-origins": [{"sha256": "ab" * 32}]}}
    advs = parse_advisory(doc)
    assert [(a.ecosystem, a.name, a.versions) for a in advs] == [("PyPI", "gz-tensor-cli", ["0.1.1"]), ("npm", "x", None)]
    assert advs[0].artifact_sha256 == ["ab" * 32]
    assert to_ns(parse_ts("2026-01-05T17:11:41Z")) == advs[0].published_ns
    assert normalise("PyPI", "Foo__Bar.baz") == "foo-bar-baz"


def test_replay_seal_and_reveal(tmp_path):
    items = [ReplayItem(Release(ecosystem="PyPI", name="gztensor-cli", version="0.1.1", published_at=""), 1, 5, ["MAL-2026-53"]),
             ReplayItem(Release(ecosystem="PyPI", name="bittensor", version="9.9.0", published_at=""), 0, None, ["benign"])]
    manifest = seal("t1", items, tmp_path / "priv", tmp_path / "pub", mode="metadata-only")
    assert "label" not in (tmp_path / "pub" / "t1.manifest.json").read_text()
    import json
    sealed = json.loads((tmp_path / "priv" / "t1.sealed.json").read_text())
    assert verify_reveal(manifest, sealed["salt"], _labels(items))
    flipped = _labels(items); flipped["PyPI:gztensor-cli@0.1.1"]["label"] = 0
    assert not verify_reveal(manifest, sealed["salt"], flipped)
