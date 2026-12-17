"""Releases with nothing to run: the honest miner calls them benign, and no round scores them."""
import io
import json
import tarfile
from types import SimpleNamespace

from feeds import inert
from feeds.download import unpacked
from scripts import audit_rounds
from subnet.miner import analyze
from subnet.miner.honest import INERT_P, HonestStrategy
from subnet.protocol.ledger import Ledger, verify_chain
from subnet.protocol.models import Release
from subnet.scoring.engine import Answer, Item, Params, score_round
from subnet.validator import main, settlement
from subnet.validator.main import Validator
from subnet.validator.store import Store

PLACEHOLDER = {"name": "x", "version": "0.0.0-stage", "stub": True}


def tarball(files: dict, links: tuple = ()) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tf:
        for name, content in files.items():
            raw = (content if isinstance(content, str) else json.dumps(content)).encode()
            info = tarfile.TarInfo(name[1:] if name.startswith("^") else f"package/{name}")   # ^: as written
            info.size = len(raw)
            tf.addfile(info, io.BytesIO(raw))
        for name in links:
            info = tarfile.TarInfo(f"package/{name}")
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tf.addfile(info)
    return out.getvalue()


def looks_inert(files: dict, metadata: dict = None, links: tuple = ()) -> bool:
    with unpacked(tarball(files, links)) as ex:
        return inert.is_inert(ex, metadata or {})


def release(name="x", **metadata) -> Release:
    return Release(ecosystem="npm", name=name, version="0.0.0-stage", published_at="2026-12-01T00:00:00Z",
                   tarball_url=f"https://registry.npmjs.org/{name}/-/{name}-0.0.0-stage.tgz",
                   metadata={"first_publish_of_name": True, **metadata})


def test_only_a_manifest_and_documents_is_inert():
    assert looks_inert({"package.json": PLACEHOLDER, "README.md": "# x", "LICENSE": "MIT"})
    assert looks_inert({"package.json": PLACEHOLDER})
    npm_init = {**PLACEHOLDER, "main": "index.js", "scripts": {"test": "exit 1"}}    # names no file in it
    assert looks_inert({"package.json": npm_init, "README.md": "# x"})


def test_anything_that_could_run_or_pull_code_is_not_inert():
    assert not looks_inert({"package.json": PLACEHOLDER, "index.js": "1"})
    assert not looks_inert({"package.json": PLACEHOLDER, "binding.gyp": "{}"})
    assert not looks_inert({"package.json": PLACEHOLDER, "lib/package.json": {}})
    assert not looks_inert({"README.md": "no manifest"})
    assert not looks_inert({"package.json": "not json"})
    for extra in ({"scripts": {"postinstall": "node x"}}, {"scripts": {"prepare": "sh"}}, {"bin": "cli"},
                  {"dependencies": {"left-pad": "1"}}, {"optionalDependencies": {"a": "1"}},
                  {"peerDependencies": {"a": "1"}}, {"directories": {"bin": "."}}):
        assert not looks_inert({"package.json": {**PLACEHOLDER, **extra}}), extra
    # Node runs whatever "main" names, whatever it is called
    for main in ("README.md", "./readme.MD", "docs/../README.md"):
        assert not looks_inert({"package.json": {**PLACEHOLDER, "main": main}, "README.md": "process.exit()"}), main
    for extra in ({"exports": "./README.md"}, {"module": "a"}, {"browser": "a"}, {"imports": {"#a": "./a"}},
                  {"scripts": {"start": "sh"}}, {"main": ["README.md"]}):
        assert not looks_inert({"package.json": {**PLACEHOLDER, **extra}, "README.md": "x"}), extra
    assert not looks_inert({"package.json": PLACEHOLDER, "^other/NOTES.md": "x"})      # a second top directory
    assert not looks_inert({"package.json": PLACEHOLDER}, {"install_scripts": {"install": "x"}})
    assert not looks_inert({"package.json": PLACEHOLDER}, {"dependency_count": 1})
    assert not looks_inert({"package.json": PLACEHOLDER}, links=("index.js",))   # not all of it could be read


def test_the_honest_miner_says_benign_and_why_with_either_detector(monkeypatch):
    data = tarball({"package.json": PLACEHOLDER, "README.md": "# x"})
    monkeypatch.setattr(analyze, "fetch", lambda url, integrity, client=None: data)
    monkeypatch.setattr(analyze, "fetch_artifact", lambda url, sha256, client=None: data)
    for detector in ("v1", "v2"):
        miner = HonestStrategy(detector=detector)
        for artifact in (None, ("http://validator/v1/artifacts/a", "a" * 64)):    # registry release, challenge
            d = miner.assess(release(), artifact)
            assert d.probability == INERT_P
            assert [e.signal for e in d.evidence] == ["no_executable_code"] and d.evidence[0].detail == inert.REASON


def validator(tmp_path) -> Validator:
    v = object.__new__(Validator)
    v.store, v.ledger = Store(tmp_path / "validator.sqlite"), Ledger(tmp_path / "ledger.sqlite")
    v.rng, v.npm = SimpleNamespace(random=lambda: 0.0), SimpleNamespace(client=None, sampled=set())
    v.pypi = SimpleNamespace(sampled=set())
    v.traffic = SimpleNamespace(state=lambda: "ok", pace_allows=lambda: True)
    v.advisories = SimpleNamespace(lookup=lambda eco, name, version: [])
    v.cfg = SimpleNamespace(update_sample=1.0, max_per_min=6, stages_s=(0.0,), maturity_s=10.0**10, max_update_unpacked=3_000_000)
    v.bucket, v.bucket_at = 6.0, main.time.monotonic()
    return v


def test_an_inert_release_is_not_challenged_and_the_ledger_says_so(tmp_path, monkeypatch):
    v = validator(tmp_path)
    monkeypatch.setattr(main.inert, "check", lambda rel, client: rel.name == "empty")
    assert v.admit(release("empty")) is False
    assert v.admit(release("empty")) is False          # said once, not at every poll
    assert v.admit(release("real")) is True
    assert [r["key"] for r in v.store.rows("SELECT key FROM items")] == ["npm:real@0.0.0-stage"]
    entries = list(v.ledger.entries())
    assert [(e.kind, e.body["key"]) for e in entries] == [("excluded", "npm:empty@0.0.0-stage")]
    assert verify_chain(iter(entries), check_signatures=False).ok
    assert audit_rounds.audit(tmp_path, say=lambda *_: None) == []
    assert v.admit(release("empty"), forced=True) is True      # asked for by name: the miners still answer
    v.store.x("DELETE FROM excluded")
    assert audit_rounds.audit(tmp_path, say=lambda *_: None)   # the list and the ledger must agree


def test_releases_admitted_earlier_are_looked_at_once(tmp_path, monkeypatch):
    v = validator(tmp_path)
    monkeypatch.setattr(main.inert, "check", lambda rel, client: False)
    for name in ("empty", "real"):
        v.admit(release(name))
    monkeypatch.setattr(main.inert, "check", lambda rel, client: rel.name == "empty")
    assert v.exclude_inert_backlog() == 1 and v.exclude_inert_backlog() == 0
    assert v.store.get("inert_backlog_done")


def test_a_round_never_takes_a_release_that_was_set_aside(tmp_path, monkeypatch):
    v = validator(tmp_path)
    for key in ("npm:empty@1", "npm:real@1"):
        v.store.x("INSERT INTO items(key, source, label, label_ns, published_ns) VALUES (?, 'feed', 1, 2, 1)", (key,))
    v.store.x("INSERT INTO excluded VALUES ('npm:empty@1', 'r', 0)")
    taken = []
    monkeypatch.setattr(settlement, "_score", lambda store, ledger, params, rows: taken.extend(rows) or ([], None, 0, {}))
    assert settlement.close_round(v.store, v.ledger, Params(min_positives=1), uid_of={}, owner_uid=0, provisional_s=0) is None
    assert [r["key"] for r in taken] == ["npm:real@1"]


def test_why_they_are_left_out_of_rounds_and_not_just_capped():
    # a miner that knows only which releases are empty, and nothing about malware
    items = [Item(f"c{i}", 0, int(i < 3), 10**9, release=f"r{i}") for i in range(50)]
    empty = {f"c{i}" for i in range(3, 18)}                    # 30% of the round
    answers = [Answer(it.challenge_id, "m", 0.0 if it.challenge_id in empty else 3 / 35, 1) for it in items]
    assert score_round(items, answers, ["m"]).miners["m"].skill > 0.05
    scored = [it for it in items if it.challenge_id not in empty]
    assert score_round(scored, answers, ["m"]).miners["m"].skill <= 1e-9
