"""Change one number in one recorded answer and show that the audit notices.

A person with the file could drop the ledger's no-update trigger and edit a row; this does exactly
that, on a copy, then runs the same audit as the replay. It succeeds (exit 0) only if the audit fails.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tarfile
import tempfile
from pathlib import Path

from scripts.audit_rounds import audit
from subnet.protocol.ledger import Ledger

ARCHIVE = Path(__file__).resolve().parents[1] / "recorded" / "netuid705-first-14-hours.tar.xz"


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(ARCHIVE) as tar:
            tar.extractall(tmp, filter="data")
        data = Path(tmp) / "validator"
        db = sqlite3.connect(data / "ledger.sqlite")
        for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
            db.execute(f"DROP TRIGGER {name}")
        seq, body = db.execute("SELECT seq, body FROM ledger WHERE kind='prediction' ORDER BY seq LIMIT 1 OFFSET 500").fetchone()
        doc = json.loads(body)
        doc["evidence"][0]["weight_ppm"] += 1
        db.execute("UPDATE ledger SET body=? WHERE seq=?", (json.dumps(doc, sort_keys=True), seq))
        db.commit()
        db.close()
        print(f"changed one evidence weight in the answer at ledger entry #{seq} by 0.000001; auditing the copy")
        last = Ledger(data / "ledger.sqlite")
        bad = audit(data, say=lambda *_: None, signatures=True, now_ns=last.get(last.head()[0]).ts_ns)
    if not bad:
        print("the audit PASSED a changed ledger: that is a bug")
        return 1
    print("the audit failed, as it should:")
    for line in bad[:3]:
        print("  ", line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
