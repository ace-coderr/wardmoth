"""The offline demo corpus: made from nothing but the repository, inert, and sealed like the live synthetic source."""
import json
import random
import socket
import tarfile
import io
import gzip

import pytest

from subnet.protocol.ledger import Ledger, verify_chain
from subnet.protocol.models import sealed_commitment
from subnet.synthetic import build, catalog, demo
from subnet.validator.store import Store


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the demo source must not open a socket")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def source(tmp_path, monkeypatch, seed=1):
    monkeypatch.setenv("WARDMOTH_HOME", str(tmp_path))
    return demo.DemoSource(Store(tmp_path / "v.sqlite"), Ledger(tmp_path / "l.sqlite"), tmp_path, rng=random.Random(seed))


def files_of(data: bytes) -> dict[str, bytes]:
    out = {}
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data))) as tar:
        for m in tar.getmembers():
            out[m.name] = tar.extractfile(m).read()
    return out


def test_the_demo_templates_are_their_own_set_with_reserved_hosts_only():
    demo.check()
    ids = {t["id"] for t in demo.DEMO_TEMPLATES}
    assert all(i.startswith("demo-") for i in ids) and not ids & {t["id"] for t in catalog.PUBLIC}
    for kind in ("malicious", "benign"):
        assert sum(t["kind"] == kind for t in demo.DEMO_TEMPLATES) >= 2 * 4      # more than the four that are active in a day


def test_a_demo_corpus_is_made_with_no_network_balanced_and_sealed(tmp_path, monkeypatch, no_network):
    s = source(tmp_path, monkeypatch)
    keys = [s.make() for _ in range(16)]
    assert all(keys) and len(set(keys)) == 16
    labels = [r["label"] for r in s.store.rows("SELECT label FROM sealed")]
    assert len(labels) == 16 and 4 <= sum(labels) <= 12 and set(labels) == {0, 1}
    for r in s.store.rows("SELECT * FROM sealed"):                             # the commitment is the live one, and public templates only
        assert r["template"].startswith("demo-")
        assert r["commitment"] == sealed_commitment(key=r["item_key"], label=r["label"], artifact_sha256=r["artifact_sha256"],
                                                    template=r["template"], salt=r["salt"])
    entries = list(s.ledger.entries())
    assert [e.kind for e in entries] == ["commit"] * 16 and verify_chain(iter(entries), check_signatures=False).ok
    assert not s.store.rows("SELECT 1 FROM items WHERE source != 'synthetic'")


def test_every_demo_package_is_inert(tmp_path, monkeypatch, no_network):
    s = source(tmp_path, monkeypatch, seed=7)
    for _ in range(40):
        s.make()
    names = sorted((tmp_path / "artifacts").glob("*.tgz"))
    assert len(names) == 40
    for path in names:
        files = files_of(path.read_bytes())
        manifest = json.loads(files["package/package.json"])
        assert manifest["private"] is True and manifest["os"] == ["wardmoth-inert"] and manifest["name"].startswith("@wm-synthetic/")
        assert all(v.startswith(build.DISABLED) for v in manifest["scripts"].values())
        for name, body in files.items():
            if name.endswith(".js"):
                assert body.startswith(b"}{ /* " + build.MARK.encode()), name           # does not parse, so cannot run
        assert not any(n.endswith(build.DROP) for n in files) and len(files) <= 12


def test_no_third_party_text_and_no_private_catalog_in_the_demo_corpus():
    import inspect
    imports = [l for l in inspect.getsource(demo).splitlines() if l.startswith(("import ", "from "))]
    assert not any(word in l for l in imports for word in ("reservoir", "feeds", "httpx", "download"))
    assert "private_catalog=None" in inspect.getsource(demo.DemoSource)
    for module in demo.MODULES:
        assert "require(" not in module                         # the demo libraries have no dependencies at all


def test_the_first_round_of_the_demo_has_enough_malicious_items_every_time(tmp_path, monkeypatch, no_network):
    # the demo closes a round at 24 challenges with 8 malicious (docker/entrypoint.sh); a deck holds 8 to 16 of each class
    for seed in range(12):
        s = source(tmp_path / f"s{seed}", monkeypatch, seed=seed) if (tmp_path / f"s{seed}").mkdir() is None else None
        for _ in range(24):
            s.make()
        assert sum(r["label"] for r in s.store.rows("SELECT label FROM sealed")) >= 8
