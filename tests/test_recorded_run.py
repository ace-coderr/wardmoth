"""The recorded run that ships in the judges' image replays and audits offline."""
import hashlib
import json
import sqlite3
import tarfile
from pathlib import Path

from scripts.audit_rounds import audit
from subnet.protocol.ledger import Ledger, head_message, verify_chain
from subnet.protocol.signing import verify_commitment

ARCHIVE = Path(__file__).resolve().parents[1] / "recorded" / "recording.tar.xz"


def unpacked(tmp_path: Path) -> Path:
    with tarfile.open(ARCHIVE) as tar:
        tar.extractall(tmp_path, filter="data")
    return tmp_path / "validator"


def test_the_archive_holds_two_databases_and_nothing_else():
    with tarfile.open(ARCHIVE) as tar:
        assert sorted(m.name for m in tar.getmembers()) == ["validator/ledger.sqlite", "validator/validator.sqlite"]
        assert all(m.isfile() for m in tar.getmembers())


def test_the_recorded_run_passes_the_audit_as_of_its_last_entry(tmp_path):
    data = unpacked(tmp_path)
    ledger = Ledger(data / "ledger.sqlite")
    last = ledger.get(ledger.head()[0])
    lines: list[str] = []
    assert audit(data, say=lines.append, signatures=True, now_ns=last.ts_ns) == []
    rounds = json.loads((ARCHIVE.parent / "recording.json").read_text())["rounds"]
    assert any(f"round {rounds['real'] + rounds['synthetic']}" in line for line in lines)


def test_the_whole_chain_verifies_and_the_validators_signed_head_is_the_last_entry(tmp_path):
    data = unpacked(tmp_path)
    ledger = Ledger(data / "ledger.sqlite")
    report = verify_chain(ledger.entries(), check_signatures=True)
    assert report.ok, report.error
    head = json.loads(sqlite3.connect(data / "validator.sqlite").execute("SELECT v FROM kv WHERE k='head'").fetchone()[0])
    seq, digest = ledger.head()
    assert (head["seq"], head["hash"]) == (seq, digest)
    verify_commitment(head_message(seq, digest), head["signature"], head["validator"])      # raises if the signature is bad


def test_no_unrevealed_label_or_seed_is_shipped(tmp_path):
    data = unpacked(tmp_path)
    db = sqlite3.connect(data / "validator.sqlite")
    assert db.execute("SELECT COUNT(*) FROM sealed WHERE revealed_ns IS NULL").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM kv WHERE k LIKE '%seed%'").fetchone()[0] == 0
    assert {r[0] for r in db.execute("SELECT DISTINCT template FROM sealed")} == {"recorded"}


def test_the_description_matches_the_archive(tmp_path):
    info = json.loads((ARCHIVE.parent / "recording.json").read_text())
    assert info["archive"] == ARCHIVE.name and info["sha256"] == hashlib.sha256(ARCHIVE.read_bytes()).hexdigest()
    data = unpacked(tmp_path)
    db = sqlite3.connect(data / "validator.sqlite")
    assert db.execute("SELECT COUNT(*) FROM rounds").fetchone()[0] == info["rounds"]["real"] + info["rounds"]["synthetic"]
    assert db.execute("SELECT COUNT(*) FROM answers").fetchone()[0] == info["answers"]
    assert Ledger(data / "ledger.sqlite").head()[0] == info["last_ledger_entry"]


def test_one_command_cuts_a_recording_from_a_data_directory_and_it_audits(tmp_path):
    """Cutting the shipped recording at its own head is the smallest data directory there is."""
    from argparse import Namespace
    from scripts import cut_recording
    data = unpacked(tmp_path / "src")
    out = tmp_path / "out"
    assert cut_recording.run(Namespace(data_dir=data, head="latest", out_dir=out, verify=False), tmp_path / "work") == 0
    info = json.loads((out / "recording.json").read_text())
    shipped = json.loads((ARCHIVE.parent / "recording.json").read_text())
    for key in ("last_ledger_entry", "head_hash", "rounds", "items", "challenges", "answers", "ledger_entries", "content_sha256"):
        assert info[key] == shipped[key], key
    assert (out / "recording.tar.xz").exists() and info["sha256"] == hashlib.sha256((out / "recording.tar.xz").read_bytes()).hexdigest()
    again = Namespace(data_dir=data, head="latest", out_dir=out, verify=True)
    assert cut_recording.run(again, tmp_path / "work2") == 0               # the same data says the same thing


def test_a_head_that_is_not_the_validators_or_not_in_the_ledger_is_refused(tmp_path):
    import pytest
    from scripts import cut_recording
    data = unpacked(tmp_path)
    head = json.loads(sqlite3.connect(data / "validator.sqlite").execute("SELECT v FROM kv WHERE k='head'").fetchone()[0])
    cut_recording.check_head(head, data)
    (tmp_path / "snapshot.json").write_text(json.dumps({"signed_head": head, "other": 1}))
    assert cut_recording.load_head(str(tmp_path / "snapshot.json"), data)["seq"] == head["seq"]       # a published snapshot works
    with pytest.raises(SystemExit):
        cut_recording.check_head({**head, "hash": "0" * 64}, data)
    with pytest.raises(Exception):
        cut_recording.check_head({**head, "validator": "5DD2rkWsCouZQFsQzjNpNBkcpUfZ1dz8ar3Vv8z29DJYCB21"}, data)
    (tmp_path / "bad.json").write_text("{}")
    with pytest.raises(SystemExit):
        cut_recording.load_head(str(tmp_path / "bad.json"), data)


def test_public_addresses_are_withheld_from_the_network_record(tmp_path):
    from scripts import cut_recording
    db = sqlite3.connect(tmp_path / "v.sqlite")
    db.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT)")
    db.execute("INSERT INTO kv VALUES ('network', ?)", ('{"axon": "8.8.4.4:8091", "other": "172.31.251.2", "doc": "203.0.113.9", "lo": "127.0.0.1"}',))
    db.commit()
    db.close()
    assert cut_recording.withhold_addresses(tmp_path / "v.sqlite") == 1
    text = sqlite3.connect(tmp_path / "v.sqlite").execute("SELECT v FROM kv").fetchone()[0]
    assert "8.8.4.4" not in text and "172.31.251.2" in text and "203.0.113.9" in text
