"""Bytes on the wire for each way of getting what the detector needs from npm and OSV.

    python scripts/measure_data_use.py [--names 80] [--write docs/data-use/candidates.json]

Takes recent names from npm's changes feed and fetches each one every way, counting bytes with
subnet/traffic.py, then compares the facts the detector reads (when the release was published, whether the
name is new, how many versions it has had, the manifest) between the full package document and the cheaper ones.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from feeds import registry                      # noqa: E402
from subnet import traffic                      # noqa: E402

ABBREVIATED = {"Accept": "application/vnd.npm.install-v1+json"}


def measure(client, meter, url, headers=None, **kw):
    before = meter.peek()
    r = client.get(url, headers={**registry.UA, **(headers or {})}, **kw)
    after = meter.peek()
    total = sum(v[0] + v[1] for v in after.values()) - sum(v[0] + v[1] for v in before.values())
    return r, total


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--names", type=int, default=80)
    ap.add_argument("--write", type=Path)
    ap.add_argument("--rev-sample", type=int, default=0, help="also test whether a low revision number marks a new package")
    a = ap.parse_args()
    meter = traffic.Meter()
    c = traffic.httpx.Client(transport=traffic.Transport(meter=meter), timeout=30)
    head = int(c.get(registry.NPM_CHANGES, params={"descending": "true", "limit": 1}, headers=registry.UA).json()["last_seq"])
    page, page_bytes = measure(c, meter, registry.NPM_CHANGES, params={"since": head - 400, "limit": 300})
    rows = [r for r in page.json()["results"] if not r.get("deleted") and not r["id"].startswith("_design/")]
    names = list(dict.fromkeys(r["id"] for r in rows))[:a.names]
    out = {"names": len(names), "changes_page_300_bytes": page_bytes, "per_name": []}
    agree = {"version": 0, "version_last_key": 0, "count": 0, "first_publish": 0, "modified_within_10min": 0,
             "manifest": 0, "n": 0}
    for name in names:
        path = registry.npm_path(name)
        full, bf = measure(c, meter, f"{registry.NPM_REGISTRY}/{path}")
        abbr, ba = measure(c, meter, f"{registry.NPM_REGISTRY}/{path}", ABBREVIATED)
        if full.status_code != 200 or abbr.status_code != 200:
            continue
        doc, ab = full.json(), abbr.json()
        times = {v: t for v, t in doc.get("time", {}).items() if v in doc.get("versions", {})}
        if not times:
            continue
        newest = max(times, key=lambda v: times[v])
        one, bv = measure(c, meter, f"{registry.NPM_REGISTRY}/{path}/{newest}")
        truth = registry.npm_release(doc, newest)
        if truth is None or one.status_code != 200:
            continue
        mine = registry.npm_release({"name": name, "versions": {newest: one.json()}, "time": {newest: times[newest]}}, newest)
        m, t = (mine.metadata if mine else {}), truth.metadata
        keys = ("install_scripts", "dependency_count", "dependencies", "repository", "has_provenance", "file_count",
                "unpacked_size", "description", "publisher", "maintainers")
        agree["n"] += 1
        agree["version"] += newest == ab.get("dist-tags", {}).get("latest")
        agree["version_last_key"] += newest == list(ab.get("versions", {}))[-1]
        agree["count"] += len(ab.get("versions", {})) == t["version_count"] + sum(1 for v in times if times[v] > times[newest])
        agree["first_publish"] += (len(ab.get("versions", {})) == 1) == bool(t["first_publish_of_name"])
        agree["manifest"] += all(m.get(k) == t.get(k) for k in keys)
        from datetime import datetime
        mod = datetime.fromisoformat(ab["modified"].replace("Z", "+00:00")).timestamp()
        pub = datetime.fromisoformat(times[newest].replace("Z", "+00:00")).timestamp()
        agree["modified_within_10min"] += abs(mod - pub) < 600
        out["per_name"].append({"name": name, "versions": len(times), "full": bf, "abbreviated": ba, "one_version": bv})
    rows = out["per_name"]
    for k in ("full", "abbreviated", "one_version"):
        v = [r[k] for r in rows]
        out[k] = {"mean": round(statistics.mean(v)), "median": round(statistics.median(v)), "p90": sorted(v)[int(len(v) * .9)],
                  "max": max(v), "total": sum(v)}
    out["agreement"] = agree
    if a.rev_sample:
        rows_all = [r for r in page.json()["results"] if not r.get("deleted") and not r["id"].startswith("_design/")]
        by_name = {}
        for r in rows_all:
            by_name[r["id"]] = int(r["changes"][0]["rev"].split("-")[0])
        picked = list(by_name.items())[:a.rev_sample]
        seen = []
        for name, rev in picked:
            r, _ = measure(c, meter, f"{registry.NPM_REGISTRY}/{registry.npm_path(name)}", ABBREVIATED)
            if r.status_code == 200:
                seen.append((rev, len(r.json().get("versions", {}))))
        new = [rev for rev, n in seen if n == 1]
        out["revision"] = {"rows_in_page": len(rows_all), "names_checked": len(seen), "new_packages": len(new),
                           "new_package_revisions": sorted(new),
                           "update_revisions_below_5": sum(1 for rev, n in seen if n > 1 and rev < 5),
                           "updates": sum(1 for rev, n in seen if n > 1)}
    # OSV
    base = "https://osv-vulnerabilities.storage.googleapis.com/npm/modified_id.csv"
    full_csv, bcsv = measure(c, meter, base)
    ranged, brange = measure(c, meter, base, {"Range": "bytes=0-32767"})
    etag = full_csv.headers.get("etag")
    cond, bcond = measure(c, meter, base, {"If-None-Match": etag} if etag else {})
    out["osv_modified_csv"] = {"full_get_wire_bytes": bcsv, "full_text_bytes": len(full_csv.content), "range_32k_wire_bytes": brange,
                               "range_status": ranged.status_code, "conditional_status": cond.status_code,
                               "conditional_wire_bytes": bcond, "etag": bool(etag)}
    out.pop("per_name")
    print(json.dumps(out, indent=1))
    if a.write:
        a.write.parent.mkdir(parents=True, exist_ok=True)
        a.write.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
