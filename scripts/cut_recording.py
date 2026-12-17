"""Cut the replay recording from a validator's data directory, check it, and write it with one command.

    python -m scripts.cut_recording --data-dir ~/.wardmoth/testnet/validator

That is the whole job. It

  1. takes the newest ledger head the validator signed (or the one you name with --head: a file, or the
     https address of a published snapshot such as .../data/snapshot/ledger.json), and checks that the head's
     signature is the validator's and that the ledger has that entry with that hash;
  2. cuts the run exactly at that head (scripts/export_recorded_run.py: nothing is signed again, labels not yet
     revealed and the seed of future challenges are left out);
  3. withholds public network addresses from the network record;
  4. runs the audit on the cut (every hash, every miner signature, every round, both settlement stages, every
     sealed label) and refuses to write anything if it fails;
  5. writes recorded/recording.tar.xz and recorded/recording.json (what it holds and its checksum).

The image, the tests and the guide read those two files, so a new cut needs no other change. Reads a copy of
the data directory; never changes it. The same data and the same head give the same content: --verify cuts again and
compares its content checksum (everything but the stored network record, which is the chain as it stood on the
day of the cut) with recording.json.

    python -m scripts.cut_recording --data-dir DIR --head https://example.github.io/wardmoth/data/snapshot/ledger.json
    python -m scripts.cut_recording --data-dir DIR --out-dir /tmp/try      # write somewhere else first
    python -m scripts.cut_recording --data-dir DIR --verify                # does recorded/ come from this data?
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from scripts.audit_rounds import audit
from scripts.export_recorded_run import cut
from subnet.protocol.ledger import Ledger, head_message, verify_chain
from subnet.protocol.signing import verify_commitment

ROOT = Path(__file__).resolve().parents[1]
NAME = "recording.tar.xz"
INFO = "recording.json"
IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def load_head(source: str, data_dir: Path) -> dict:
    """A signed head: the validator's newest, a file, or the ``signed_head`` of a published snapshot."""
    if source == "latest":
        db = sqlite3.connect(f"file:{data_dir / 'validator.sqlite'}?mode=ro", uri=True)
        row = db.execute("SELECT v FROM kv WHERE k='head'").fetchone()
        db.close()
        if not row:
            raise SystemExit("the validator has not signed a head yet (it signs one every few minutes while it runs)")
        doc = json.loads(row[0])
    elif source.startswith("https://"):
        with urllib.request.urlopen(source, timeout=60) as r:
            doc = json.load(r)
    else:
        doc = json.loads(Path(source).read_text())
    doc = doc.get("signed_head", doc)
    if not {"seq", "hash", "signature", "validator"} <= set(doc):
        raise SystemExit("that is not a signed head: it needs seq, hash, signature and validator")
    return {k: doc[k] for k in ("seq", "hash", "signature", "validator", "at_ns") if k in doc}


def check_head(head: dict, data_dir: Path) -> None:
    ledger = Ledger(data_dir / "ledger.sqlite")
    entry = ledger.get(head["seq"])
    if entry is None or entry.hash != head["hash"]:
        raise SystemExit(f"this ledger has no entry #{head['seq']} with the hash the head names")
    verify_commitment(head_message(head["seq"], head["hash"]), head["signature"], head["validator"])   # raises if it is not theirs


def withhold_addresses(db_path: Path) -> int:
    """Public IPv4 addresses in the stored network record become 'withheld'; private and documentation ranges stay."""
    db = sqlite3.connect(db_path)
    row = db.execute("SELECT v FROM kv WHERE k='network'").fetchone()
    n = 0
    if row:
        def hide(m: re.Match) -> str:
            nonlocal n
            try:
                ip = ipaddress.ip_address(m.group(0))
            except ValueError:
                return m.group(0)
            if ip.is_global and not ip.is_multicast:
                n += 1
                return "withheld"
            return m.group(0)
        db.execute("UPDATE kv SET v=? WHERE k='network'", (IPV4.sub(hide, row[0]),))
        db.commit()
    db.close()
    return n


def write_archive(work: Path, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out, "w:xz", preset=9) as tar:
        for f in sorted(work.glob("*.sqlite")):
            info = tar.gettarinfo(f, arcname=f"validator/{f.name}")
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            info.mode = 0o644
            with open(f, "rb") as fh:
                tar.addfile(info, fh)


def content_digest(work: Path) -> str:
    """A checksum of what the recording says: every row of the ledger and of every table, but not the stored network
    record, which is the chain as it stood on the day of the cut and so differs from one cut to the next. Rows are
    hashed as values, so the result does not depend on the SQLite version that wrote or reads the files."""
    h = hashlib.sha256()
    for name in ("ledger.sqlite", "validator.sqlite"):
        db = sqlite3.connect(f"file:{work / name}?mode=ro", uri=True)
        for table, sql in db.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
            h.update(f"{table}|{sql}\n".encode())
            for row in db.execute(f'SELECT * FROM "{table}" ORDER BY rowid'):
                if table == "kv" and row[0] == "network":
                    continue
                h.update(repr(row).encode() + b"\n")
        db.close()
    return h.hexdigest()


def describe(work: Path, head: dict, counts: dict, archive: Path) -> dict:
    db = sqlite3.connect(f"file:{work / 'validator.sqlite'}?mode=ro", uri=True)
    one = lambda sql: db.execute(sql).fetchone()[0]
    first = sqlite3.connect(f"file:{work / 'ledger.sqlite'}?mode=ro", uri=True).execute("SELECT MIN(ts_ns), MAX(ts_ns) FROM ledger").fetchone()
    config = json.loads(one("SELECT v FROM kv WHERE k='config'"))
    info = {
        "archive": archive.name, "netuid": config["netuid"], "validator": head["validator"],
        "first_ledger_entry": 0, "last_ledger_entry": head["seq"], "head_hash": head["hash"],
        "ledger_began": datetime.fromtimestamp(first[0] / 1e9, timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "cut_at": datetime.fromtimestamp(first[1] / 1e9, timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "hours": round((first[1] - first[0]) / 3.6e12, 1),
        "ledger_entries": counts["ledger_entries"],
        "rounds": {"real": one("SELECT COUNT(*) FROM rounds WHERE COALESCE(pool,'real')='real'"),
                   "synthetic": one("SELECT COUNT(*) FROM rounds WHERE pool='synthetic'"),
                   "final": one("SELECT COUNT(*) FROM rounds WHERE final_ns IS NOT NULL")},
        "items": {"npm": one("SELECT COUNT(*) FROM items WHERE source!='synthetic' AND ecosystem='npm'"),
                  "pypi": one("SELECT COUNT(*) FROM items WHERE source!='synthetic' AND ecosystem!='npm'"),
                  "synthetic": one("SELECT COUNT(*) FROM items WHERE source='synthetic'"),
                  "labelled_malicious_real": one("SELECT COUNT(*) FROM items WHERE source!='synthetic' AND label=1")},
        "challenges": counts["challenges"], "answers": counts["answers"],
        "network_record_block": json.loads(one("SELECT v FROM kv WHERE k='network'")).get("block"),
        "archive_bytes": archive.stat().st_size,
        "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "content_sha256": content_digest(work),
    }
    db.close()
    return info


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data-dir", type=Path, default=Path.home() / ".wardmoth" / "testnet" / "validator")
    ap.add_argument("--head", default="latest", help="latest (default), a file, or the https address of a published snapshot")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "recorded")
    ap.add_argument("--verify", action="store_true", help="cut again and compare with the recording.json in --out-dir; write nothing")
    a = ap.parse_args()
    if not (a.data_dir / "ledger.sqlite").exists():
        print(f"no ledger in {a.data_dir}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        return run(a, Path(tmp))


def run(a, tmp: Path) -> int:
    head = load_head(a.head, a.data_dir)
    check_head(head, a.data_dir)
    print(f"head: ledger entry #{head['seq']}, signed by {head['validator']}; signature and hash check out")
    work = tmp / "validator"
    work.mkdir(parents=True)
    counts = cut(a.data_dir, head, work)
    hidden = withhold_addresses(work / "validator.sqlite")
    print(f"cut: {counts['ledger_entries']} ledger entries, {counts['rounds']} rounds, {counts['items']} releases, "
          f"{counts['challenges']} challenges, {counts['answers']} answers; {hidden} public addresses withheld")
    checked = tmp / "checked"                       # the audit opens the databases for writing: it gets a copy, the recording stays as cut
    shutil.copytree(work, checked)
    ledger = Ledger(checked / "ledger.sqlite")
    report = verify_chain(ledger.entries(), check_signatures=True)
    if not report.ok:
        print(f"the hash chain of the cut fails: {report.error}", file=sys.stderr)
        return 1
    print("audit: hash chain, miner signatures, rounds, settlement, sealed labels ...")
    bad = audit(checked, say=lambda *_: None, signatures=True, now_ns=ledger.get(ledger.head()[0]).ts_ns)
    if bad:
        print("the audit fails on the cut, nothing was written:\n  " + "\n  ".join(bad[:10]), file=sys.stderr)
        return 1
    print("audit: passed")
    db = sqlite3.connect(f"file:{work / 'validator.sqlite'}?mode=ro", uri=True)
    left = db.execute("SELECT (SELECT COUNT(*) FROM sealed WHERE revealed_ns IS NULL), "
                      "(SELECT COUNT(*) FROM kv WHERE k LIKE '%seed%')").fetchone()
    db.close()
    if any(left):
        print(f"the cut still holds {left[0]} unrevealed labels or {left[1]} seeds", file=sys.stderr)
        return 1
    staged = tmp / NAME
    write_archive(work, staged)
    info = describe(work, head, counts, staged)
    target = a.out_dir / INFO
    if a.verify:
        old = json.loads(target.read_text()) if target.exists() else {}
        same = old.get("content_sha256") == info["content_sha256"]
        print(f"verify: {'the recording in ' + str(a.out_dir) + ' says exactly what this cut says' if same else 'DIFFERENT from ' + str(target)} "
              f"(content sha256 {info['content_sha256'][:16]})")
        return 0 if same else 1
    a.out_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(staged, a.out_dir / NAME)
    target.write_bytes((json.dumps(info, indent=2) + "\n").encode())
    print(f"wrote {a.out_dir / NAME} ({info['archive_bytes'] / 1e6:.1f} MB) and {target}")
    print(json.dumps({k: info[k] for k in ("last_ledger_entry", "cut_at", "hours", "rounds", "items", "challenges", "answers")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
