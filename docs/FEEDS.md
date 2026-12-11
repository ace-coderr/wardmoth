# Live feeds and label sources (verified 2026-12-11)

Each endpoint below was called live on 2026-12-11 before any code depended on it.

## New releases

| Registry | Endpoint | What it gives | Checked |
| --- | --- | --- | --- |
| npm | `GET https://replicate.npmjs.com/registry/_changes?since=<seq>&limit=N` | Ordered change stream (`seq`, package `id`). `descending=true&limit=1` returns the head `last_seq`. The registry root reports `engine: npm-replicate`, ~4.7M docs. | 200 OK, seq ~151.78M |
| npm | `GET https://registry.npmjs.org/<name>` (scoped: `@scope%2Fname`) | Packument: `time` per version, `versions[v].dist` (`tarball`, `integrity` sha512, `signatures`, `attestations` when provenance exists), `scripts`, `_npmUser`, `maintainers` | 200 OK |
| PyPI | XML-RPC `changelog_last_serial()` / `changelog_since_serial(serial)` at `https://pypi.org/pypi` | Gap-free event log: `[name, version, ts, action, serial]`. We use `action == "new release"`. | serial ~44.94M |
| PyPI | `GET https://pypi.org/pypi/<name>/<version>/json` and `/pypi/<name>/json` | Files (`url`, `digests.sha256`, `upload_time_iso_8601`, `packagetype`) and project history | 200 OK |
| PyPI | `https://pypi.org/rss/updates.xml`, `/rss/packages.xml` | Latest ~40 events only. Kept as a fallback; it has gaps under load. | 200 OK |

Measured in one live sample: resolving 40 npm releases took 47 s (one packument fetch each), and 25 PyPI releases took 25 s. Of 12 releases downloaded, 11 were fetched, integrity-checked and unpacked. One npm tarball returned 404 seconds after publication and was skipped safely.

## Labels

| Source | Endpoint | Use |
| --- | --- | --- |
| OSV bulk export | `https://osv-vulnerabilities.storage.googleapis.com/<eco>/modified_id.csv` and `.../<eco>/<ID>.json` | Incremental sync of `MAL-` advisories with their `published` time. 225,992 npm `MAL-` rows on 2026-12-11. |
| OSV API | `POST https://api.osv.dev/v1/query` `{package:{name,ecosystem},version}` | Point lookups |
| OpenSSF malicious-packages | `github.com/ossf/malicious-packages/osv/malicious/<eco>/<name>/MAL-*.json` | Same records with source reports, for the replay set |
| npm security holding | packument whose latest version is `0.0.1-security` | Registry takedown for malware |
| PyPI removal | project or release JSON returns 404, or a release is missing from the project's release list | Registry takedown (reason not stated by PyPI, so used only together with other evidence; see groundtruth/) |
