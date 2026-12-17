"""Cut a recorded run out of a validator's data directory, so anyone can replay and audit it offline.

    (scripts/cut_recording.py does all of this in one command, and checks the result)
    python -m scripts.export_recorded_run --data-dir ~/.wardmoth/testnet/validator \
        --head head.json --out recorded/recording.tar.xz

``head.json`` is a signed ledger head the validator itself published (the ``signed_head`` of a
snapshot under ``data/snapshot/ledger.json``). The run is cut exactly at that head, so the head's
signature still verifies and nothing here is signed again. What is kept:

* every ledger entry up to the head, unchanged (same hashes, same signatures);
* every database row that belongs to that stretch: rounds closed by then, challenges that were
  finished by then with their answers, releases first seen by then, sealed synthetic labels that
  were revealed by then, weight submissions and anchors made by then;
* labels given after the cut are taken off again, and the moving averages are replayed from the
  rounds that remain, so the audit sees a database that is consistent with the ledger.

What is left out on purpose: sealed labels not yet revealed at the cut and the seed that draws the
validator's future synthetic challenges, the names of the private templates, downloaded
artifacts, logs and wallet files. Reads a copy; never changes the data directory.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import tarfile
import tempfile
from pathlib import Path

from subnet.scoring.engine import Params

KEEP_KV = ("config", "head", "network")
PUBLIC_TEMPLATE = "recorded"


def copy_db(src: Path, dst: Path) -> sqlite3.Connection:
    """A consistent copy of a database that may be in use, opened for writing."""
    a = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    b = sqlite3.connect(dst)
    a.backup(b)
    a.close()
    return b


def marks(n: int) -> str:
    return ",".join("?" * n)


def delete_in(c: sqlite3.Connection, table: str, column: str, values: list) -> None:
    for i in range(0, len(values), 500):
        part = values[i:i + 500]
        c.execute(f"DELETE FROM {table} WHERE {column} IN ({marks(len(part))})", part)


def cut(data_dir: Path, head: dict, work: Path) -> dict:
    seq = head["seq"]
    # the ledger refuses deletes, so the cut is made by copying the entries up to the head into a new file
    src = sqlite3.connect(f"file:{data_dir / 'ledger.sqlite'}?mode=ro", uri=True)
    led = sqlite3.connect(work / "ledger.sqlite")
    for (sql,) in src.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
                              "ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END"):
        led.execute(sql)
    rows = src.execute("SELECT seq, kind, ts_ns, prev, hash, body FROM ledger WHERE seq <= ? ORDER BY seq", (seq,))
    led.executemany("INSERT INTO ledger(seq, kind, ts_ns, prev, hash, body) VALUES (?,?,?,?,?,?)", rows)
    src.close()
    top = led.execute("SELECT seq, hash, ts_ns FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
    if top[0] != seq or top[1] != head["hash"]:
        raise SystemExit(f"the ledger has no entry #{seq} with the hash the head names")
    t = top[2]
    excluded = {json.loads(b).get("key") for (b,) in led.execute("SELECT body FROM ledger WHERE kind='excluded'")}
    led.commit()
    led.execute("VACUUM")
    led.close()

    db = copy_db(data_dir / "validator.sqlite", work / "validator.sqlite")
    db.row_factory = sqlite3.Row
    x = db.execute

    x("DELETE FROM rounds WHERE ledger_seq IS NULL OR ledger_seq > ?", (seq,))
    x("UPDATE rounds SET final_ns=NULL, final_n_items=NULL, final_n_positives=NULL, final_base_rate=NULL, "
      "final_changed=NULL, final_result=NULL, final_ledger_seq=NULL")
    kept_rounds = {r[0] for r in x("SELECT round_id FROM rounds")}

    # sealed labels: only those revealed by the cut; the rest would give away answers that were still secret
    unrevealed = [r[0] for r in x("SELECT item_key FROM sealed WHERE revealed_ns IS NULL OR revealed_ns > ? OR created_ns > ?", (t, t))]
    delete_in(db, "sealed", "item_key", unrevealed)
    x("UPDATE sealed SET template=?", (PUBLIC_TEMPLATE,))

    # challenges that were still open at the cut are not in the database; their ledger entries stay
    unfinished = [r[0] for r in x("SELECT challenge_id FROM challenges WHERE ledger_seq > ? OR deadline_ns > ?", (seq, t))]
    delete_in(db, "answers", "challenge_id", unfinished)
    delete_in(db, "failures", "challenge_id", unfinished)
    delete_in(db, "challenges", "challenge_id", unfinished)
    x("DELETE FROM answers WHERE ledger_seq > ?", (seq,))
    x("DELETE FROM items WHERE first_seen_ns > ?", (t,))
    delete_in(db, "items", "key", sorted(set(unrevealed)))
    x("DELETE FROM challenges WHERE item_key NOT IN (SELECT key FROM items)")
    x("DELETE FROM answers WHERE challenge_id NOT IN (SELECT challenge_id FROM challenges)")
    x("DELETE FROM failures WHERE challenge_id NOT IN (SELECT challenge_id FROM challenges)")
    x("DELETE FROM schedule WHERE item_key NOT IN (SELECT key FROM items)")
    x("UPDATE schedule SET done=0 WHERE due_ns > ?", (t,))

    # labels given after the cut are taken off again, and so is a place in a round that closed after it;
    # no release is settled for good yet
    x("UPDATE items SET label=NULL, label_ns=NULL, label_sources=NULL, labelled_at_ns=NULL WHERE labelled_at_ns > ?", (t,))
    x("UPDATE items SET round_id=NULL WHERE round_id IS NOT NULL AND round_id NOT IN (%s)" % (marks(len(kept_rounds)) or "NULL"),
      tuple(kept_rounds))
    x("UPDATE items SET final_label=NULL, final_label_ns=NULL, final_sources=NULL")
    x("DELETE FROM excluded WHERE key NOT IN (%s)" % marks(len(excluded)), tuple(excluded))
    x("DELETE FROM gate WHERE ledger_seq IS NULL OR ledger_seq > ?", (seq,))
    x("DELETE FROM weight_sets WHERE at_ns > ?", (t,))
    x("DELETE FROM anchors WHERE at_ns > ? OR seq > ?", (t, seq))
    x("DELETE FROM kv WHERE k NOT IN (%s)" % marks(len(KEEP_KV)), KEEP_KV)
    x("INSERT OR REPLACE INTO kv(k, v) VALUES ('head', ?)", (json.dumps(head),))

    # the moving averages after exactly these rounds, with the rule the audit replays
    alpha = Params().ema_alpha
    for pool, table in (("real", "miner_state"), ("synthetic", "miner_state_synthetic")):
        uid = {r["hotkey"]: r["uid"] for r in x(f"SELECT hotkey, uid FROM {table}")}
        ema: dict[str, float] = {}
        count: dict[str, int] = {}
        for r in x("SELECT result, pool FROM rounds ORDER BY round_id"):
            if (r["pool"] or "real") != pool:
                continue
            for m, v in json.loads(r["result"]).items():
                ema[m] = (1 - alpha) * ema.get(m, 0.0) + alpha * v["skill"]
                count[m] = count.get(m, 0) + 1
        x(f"DELETE FROM {table}")
        for m, e in ema.items():
            x(f"INSERT INTO {table}(hotkey, ema, rounds, uid) VALUES (?,?,?,?)", (m, e, count[m], uid.get(m)))
    db.commit()
    db.execute("VACUUM")
    out = {"ledger_entries": seq + 1, "rounds": len(kept_rounds),
           "items": x("SELECT COUNT(*) FROM items").fetchone()[0],
           "challenges": x("SELECT COUNT(*) FROM challenges").fetchone()[0],
           "answers": x("SELECT COUNT(*) FROM answers").fetchone()[0], "head_ns": t}
    db.close()
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data-dir", type=Path, required=True)
    ap.add_argument("--head", type=Path, required=True, help="JSON file with a signed head the validator published")
    ap.add_argument("--out", type=Path, required=True, help="the .tar.xz to write")
    a = ap.parse_args()
    head = json.loads(a.head.read_text())
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "validator"
        work.mkdir()
        counts = cut(a.data_dir, head, work)
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(a.out, "w:xz", preset=9) as tar:
            for f in sorted(work.iterdir()):
                info = tar.gettarinfo(f, arcname=f"validator/{f.name}")
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = 0
                info.mode = 0o644
                with open(f, "rb") as fh:
                    tar.addfile(info, fh)
    counts["archive_mb"] = round(a.out.stat().st_size / 1e6, 2)
    print(json.dumps(counts, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
