"""The synthetic source: variants that cannot run, labels sealed until the deadline, scored apart."""
import gzip
import io
import json
import random
import shutil
import subprocess
import tarfile

import pytest

from scripts import audit_rounds
from subnet.protocol.ledger import Ledger, verify_chain
from subnet.protocol.models import Challenge, Release, Sealed, sealed_commitment
from subnet.scoring.engine import MinerState, Params, combine
from subnet.synthetic import build, catalog
from subnet.validator import settlement
from subnet.validator.store import Store
from subnet.validator.synthetic import Source

NS = 1_000_000_000
T0 = 1_797_000_000 * NS


def tarball(extra: dict | None = None) -> bytes:
    files = {"package.json": json.dumps({"name": "left-thing", "version": "2.3.4", "main": "index.js",
                                         "repository": "github:someone/left-thing", "author": "Someone",
                                         "scripts": {"test": "node test.js"}}),
             "index.js": "module.exports = (s) => s.trim();\n", "test.js": "require('.')(' x ');\n",
             "README.md": "# left-thing\n", "native.node": "ELF", **(extra or {})}
    return build.pack({k: v.encode() for k, v in files.items()})


BASE = Release(ecosystem="npm", name="left-thing", version="2.3.4", published_at="2026-12-13T08:00:00Z",
               tarball_url="https://registry.npmjs.org/left-thing/-/left-thing-2.3.4.tgz", tarball_integrity="sha256:00",
               metadata={"created": "2020-01-01T00:00:00Z", "version_count": 9, "previous_version": "2.3.3",
                         "first_publish_of_name": False, "file_count": 5, "unpacked_size": 900})


def members(data: bytes) -> dict[str, str]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        return {m.name.removeprefix("package/"): t.extractfile(m).read().decode() for m in t}


@pytest.mark.parametrize("template", catalog.PUBLIC, ids=lambda t: t["id"])
def test_every_variant_is_inert_scrubbed_and_reproducible(tmp_path, monkeypatch, template):
    monkeypatch.setenv("WARDMOTH_HOME", str(tmp_path))
    catalog.check(template)
    v = build.mutate(BASE, tarball(), template, random.Random(7))
    files = members(v.data)
    manifest = json.loads(files["package.json"])
    assert manifest["private"] is True and manifest["os"] == ["wardmoth-inert"]          # npm will not publish or install it
    assert manifest["name"].startswith("@wm-synthetic/") and "-wmsynth." in manifest["version"]
    assert all(s.startswith("exit 0 #") for s in manifest["scripts"].values())
    assert not {"repository", "author", "bin"} & set(manifest)
    assert not [f for f in files if f.endswith((".md", ".node"))]
    code = [f for f in files if f.endswith((".js", ".cjs", ".mjs"))]
    assert code and all(files[f].startswith("}{ /* wardmoth synthetic sample") for f in code)
    if shutil.which("node"):                                                             # really cannot be run
        for f in code:
            p = tmp_path / "probe.js"
            p.write_text(files[f])
            assert subprocess.run(["node", "--check", str(p)], capture_output=True).returncode != 0
    assert v.label == int(template["kind"] == "malicious") and v.release.tarball_url is None
    assert v.release.metadata["synthetic"] is True and v.release.metadata["repository"] is None
    assert "2.3.4" not in json.dumps(v.release.model_dump()) and "2020-01-01" not in json.dumps(v.release.metadata)
    assert not any("left-thing" in body for body in files.values())      # nothing names the original
    again = build.mutate(BASE, tarball(), template, random.Random(7))
    assert again.release.name == v.release.name and members(again.data) == files


@pytest.mark.parametrize("bad", ["fetch('https://evil.com/x')", "host = 'evil.io'", "connect('8.8.8.8')",
                                 "new WebSocket('wss://attacker.example.net.evil.ru')"])
def test_a_template_naming_a_real_host_is_refused(bad):
    with pytest.raises(ValueError):
        catalog.check({"id": "x", "kind": "malicious", "append": bad})


def test_a_chimera_has_no_single_original_and_looks_nothing_like_its_sources(tmp_path, monkeypatch):
    monkeypatch.setenv("WARDMOTH_HOME", str(tmp_path))
    code = ("// adds two numbers\nfunction addThem(first, second) {\n  const total = first + second;\n  return total;\n}\n"
            "function twice(value) { return addThem(value, value); }\nmodule.exports = { addThem, twice };\n")
    parts = [(BASE.model_copy(update={"name": name}), tarball({"index.js": code, f"lib/{name}.js": code.replace("Them", name.split("-")[0].title())}))
             for name in ("alpha-tools", "bravo-utils", "carbon-kit")]
    v = build.chimera(parts, catalog.PUBLIC[0], random.Random(3))
    files = members(v.data)
    scripts = {f: body for f, body in files.items() if f.endswith(".js")}
    assert "index.js" in scripts and len(scripts) >= 4                 # spliced modules and the added file
    assert all(body.startswith("}{ /* wardmoth synthetic sample") for body in scripts.values())
    everything = "".join(files.values())
    assert not any(name in everything for name in ("alpha-tools", "bravo-utils", "carbon-kit", "adds two numbers"))
    assert not any(line in everything for line in ("const total = first + second;", "function twice(value)"))
    manifest = json.loads(files["package.json"])
    assert manifest["private"] and manifest["os"] == ["wardmoth-inert"] and manifest["name"].startswith("@wm-synthetic/")
    with pytest.raises(build.Unsuitable):
        build.chimera([parts[0], parts[0]], catalog.PUBLIC[0], random.Random(3))


def test_refactoring_keeps_broken_code_and_renames_consistently():
    from subnet.synthetic.refactor import refactor
    broken = b"}{ not javascript ("
    assert refactor(broken, random.Random(1)) == broken
    out = refactor(b"const secretValue = 1; send(secretValue); const o = { keep: 2 }; o.keep;", random.Random(1)).decode()
    assert "secretValue" not in out and out.count("send(") == 1 and "keep" in out
    name = out.split("=")[0].split()[-1]
    assert f"send({name})" in out.replace("\n", "")


def world(tmp_path, monkeypatch, n=8):
    """A validator's store with ``n`` sealed challenges, each already answered by two miners."""
    monkeypatch.setenv("WARDMOTH_HOME", str(tmp_path))
    store, ledger = Store(tmp_path / "validator.sqlite"), Ledger(tmp_path / "ledger.sqlite")
    source = Source(store, ledger, tmp_path, rng=random.Random(1))
    for i in range(n):
        kind = "malicious" if i % 2 else "benign"
        template = [t for t in catalog.PUBLIC if t["kind"] == kind][i % 3]
        v = build.mutate(BASE, tarball(), template, random.Random(i))
        key = source.seal(v, f"npm:base{i}@1", now_ns=T0 + i * NS)
        s = store.one("SELECT * FROM sealed WHERE item_key=?", (key,))
        ch = Challenge.make(netuid=1, validator_hotkey="5" * 48, release=v.release, stage=0, window_s=60, now_ns=T0 + i * NS + 1,
                            synthetic=Sealed(commitment=s["commitment"], artifact_sha256=s["artifact_sha256"], artifact_port=8300))
        e = ledger.append("challenge", {"challenge": json.loads(ch.model_dump_json()), "asked": ["sharp", "lazy"]},
                          ts_ns=ch.issued_at_ns)
        store.x("INSERT INTO challenges VALUES (?,?,?,?,?,?,?,?)",
                (ch.challenge_id, key, 0, ch.issued_at_ns, ch.deadline_ns, e.seq, 2, 2))
        for miner, p in (("sharp", 0.9 if v.label else 0.05), ("lazy", 0.0)):
            at = ch.issued_at_ns + NS
            pe = ledger.append("prediction", {"challenge_id": ch.challenge_id, "miner_hotkey": miner, "received_ns": at,
                                              "abstain": False, "p_ppm": int(p * 1e6)}, ts_ns=at)
            store.x("INSERT INTO answers VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (ch.challenge_id, miner, 1, p, 0, at, 1000, "m", "[]", pe.seq))
    return store, ledger, source


def close(store, ledger):
    params = Params(min_items=8, min_positives=4, family_cap=10**9)
    return settlement.close_round(store, ledger, params, uid_of={"sharp": 1, "lazy": 2}, owner_uid=0,
                                  provisional_s=0, pool="synthetic", now_ns=T0 + 1000 * NS)


def test_labels_stay_sealed_until_the_deadline_then_score_in_their_own_pool(tmp_path, monkeypatch):
    store, ledger, source = world(tmp_path, monkeypatch)
    assert store.rows("SELECT 1 FROM items WHERE label IS NOT NULL") == []
    assert source.reveal(now_ns=T0 + 30 * NS) == 0                  # still inside the window
    assert close(store, ledger) is None
    assert source.reveal(now_ns=T0 + 100 * NS) == 8
    assert close(store, ledger) == 1
    real, synth = settlement.miner_states(store), settlement.miner_states(store, "synthetic")
    assert real == {} and synth["sharp"].ema > 0 > synth["lazy"].ema and synth["sharp"].rounds == 1
    assert verify_chain(ledger.entries(), check_signatures=False).ok
    assert audit_rounds.audit(tmp_path, say=lambda *_: None) == []


def test_a_swapped_label_or_a_hidden_reveal_fails_the_audit(tmp_path, monkeypatch):
    store, ledger, source = world(tmp_path, monkeypatch)
    quiet = lambda *_: None
    # commitments that are never revealed are called out once they are an hour old
    assert any("never revealed" in v for v in audit_rounds.audit_seals(store, ledger, tmp_path, say=quiet,
                                                                       now_ns=10**19))
    s = store.one("SELECT * FROM sealed LIMIT 1")
    ledger.append("reveal", {"key": s["item_key"], "label": 1 - s["label"], "template": s["template"],
                             "salt": s["salt"], "artifact_sha256": s["artifact_sha256"]})
    bad = audit_rounds.audit_seals(store, ledger, tmp_path, say=quiet, now_ns=T0 + 100 * NS)
    assert any("does not match its commitment" in v for v in bad)


def test_a_commitment_is_bound_to_every_field_and_into_the_signed_challenge_id():
    args = dict(key="k", label=1, artifact_sha256="a" * 64, template="t", salt="s")
    for field, other in (("key", "k2"), ("label", 0), ("artifact_sha256", "b" * 64), ("template", "u"), ("salt", "z")):
        assert sealed_commitment(**args) != sealed_commitment(**{**args, field: other})
    ch = Challenge.make(netuid=1, validator_hotkey="5" * 48, release=BASE, stage=0, window_s=60,
                        synthetic=Sealed(commitment="c" * 64, artifact_sha256="a" * 64, artifact_port=8300))
    assert ch.expected_id() == ch.challenge_id
    forged = ch.model_copy(update={"synthetic": ch.synthetic.model_copy(update={"commitment": "d" * 64})})
    assert forged.expected_id() != ch.challenge_id


def test_the_deck_is_balanced_and_a_base_is_used_once(tmp_path, monkeypatch):
    monkeypatch.setenv("WARDMOTH_HOME", str(tmp_path))
    store = Store(tmp_path / "v.sqlite")
    source = Source(store, Ledger(tmp_path / "l.sqlite"), tmp_path, rng=random.Random(3))
    monkeypatch.setattr("subnet.validator.synthetic.fetch", lambda *a, **k: tarball())
    for i in range(120):                                              # three sources go into each variant
        source.offer(BASE.model_copy(update={"name": f"thing-{i}", "version": "2.3.4"}))
    keys = [source.make()]
    size = len(source.deck) + 1
    keys += [source.make() for _ in range(size - 1)]                  # exactly one deck
    assert size in range(16, 33, 2) and all(keys) and len(set(keys)) == size
    labels = [r["label"] for r in store.rows("SELECT label FROM sealed")]
    assert sum(labels) == size // 2 == len(labels) - sum(labels)
    used = [k for r in store.rows("SELECT base_key FROM sealed") for k in r["base_key"].split()]
    assert len(used) == len(set(used)) == 3 * size                    # no release is spliced twice
    source.bases.clear()
    for name in [k.split(":")[1].split("@")[0] for k in used[:3]]:
        source.offer(BASE.model_copy(update={"name": name}))
    assert source.make() is None                                      # already used


def test_real_world_weighs_more_once_both_pools_have_rounds():
    real = {"a": MinerState(0.4, 2), "b": MinerState(0.0, 2)}
    synth = {"a": MinerState(0.0, 3), "b": MinerState(0.4, 3)}
    both = combine(real, synth, Params())
    assert both["a"].ema == pytest.approx(0.28) and both["b"].ema == pytest.approx(0.12)
    assert both["a"].rounds == 5
    assert combine({}, synth, Params())["b"].ema == pytest.approx(0.4)        # only one pool exists: it counts alone


def test_a_round_says_how_its_challenges_were_built_and_nothing_more(tmp_path, monkeypatch):
    from api.app import round_generator
    store, ledger, source = world(tmp_path, monkeypatch, n=2)      # sealed from one release each
    store.db.execute("UPDATE items SET round_id=1")
    r = {"round_id": 1, "pool": "synthetic"}
    assert round_generator(store.db, r) == "single"
    first = store.one("SELECT item_key FROM sealed")["item_key"]
    store.db.execute("UPDATE sealed SET base_key='npm:a@1 npm:b@1 npm:c@1' WHERE item_key=?", (first,))
    assert round_generator(store.db, r) == "single+chimera"
    assert round_generator(store.db, {"round_id": 1, "pool": "real"}) is None
