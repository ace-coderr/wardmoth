"""Re-read the real training releases with detector v2's capability features.

Input:  $WARDMOTH_HOME/train/dataset.jsonl and dataset_neg.jsonl (scripts/build_training_set.py)
Output: $WARDMOTH_HOME/train/dataset_v2.jsonl (resumable), same releases and labels

Each release that is still downloadable goes through the same hostile-archive path as a miner's
analysis: fetched, unpacked into quarantine, read, deleted. Nothing is installed or run.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from feeds.registry import NPM_REGISTRY, UA, npm_path, npm_release
from subnet.miner.analyze import analyse

HOME = Path(os.environ.get("WARDMOTH_HOME", Path.home() / ".wardmoth"))
OUT = HOME / "train" / "dataset_v2.jsonl"


def main() -> int:
    rows = {}
    for name in ("dataset.jsonl", "dataset_neg.jsonl"):
        for line in (HOME / "train" / name).read_text().splitlines():
            r = json.loads(line)
            if r["ecosystem"] == "npm":
                rows.setdefault(r["key"], r)
    done = {json.loads(l)["key"] for l in OUT.read_text().splitlines()} if OUT.exists() else set()
    todo = [r for k, r in rows.items() if k not in done]
    print(f"{len(rows)} releases, {len(done)} already read", flush=True)
    client = httpx.Client(timeout=30, follow_redirects=False)
    lock, gone = threading.Lock(), []

    def one(row: dict) -> None:
        try:
            r = client.get(f"{NPM_REGISTRY}/{npm_path(row['name'])}", headers=UA)
            doc = r.json() if r.status_code == 200 and len(r.content) <= 8 * 1024 * 1024 else None
            rel = npm_release(doc, row["version"]) if doc and row["version"] in (doc.get("versions") or {}) else None
            if rel is None:
                gone.append(row["key"])
                return
            a = analyse(rel, client, detector="v2")
            if a.error:
                gone.append(row["key"])
                return
            out = {k: row[k] for k in ("key", "ecosystem", "name", "version", "published_at", "label", "source")}
            out["features"] = a.features
            with lock, OUT.open("a") as fh:
                fh.write(json.dumps(out) + "\n")
        except Exception as exc:        # a network hiccup: the run is resumable
            print("skip", row["key"], type(exc).__name__, flush=True)

    with ThreadPoolExecutor(6) as pool:
        for i, _ in enumerate(pool.map(one, todo), 1):
            if i % 100 == 0:
                print(f"{i}/{len(todo)}", flush=True)
    print(f"done; {len(gone)} no longer available or unreadable")
    return 0


if __name__ == "__main__":
    sys.exit(main())
