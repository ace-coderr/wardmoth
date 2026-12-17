"""The recorded run that ships in the judges' image replays and audits offline."""
import json
import sqlite3
import tarfile
from pathlib import Path

from scripts.audit_rounds import audit
from subnet.protocol.ledger import Ledger, head_message, verify_chain
from subnet.protocol.signing import verify_commitment

ARCHIVE = Path(__file__).resolve().parents[1] / "recorded" / "netuid705-first-14-hours.tar.xz"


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
    assert any("round 4" in line for line in lines)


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
