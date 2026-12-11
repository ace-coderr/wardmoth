# Ground truth

## Live labels (the only labels that pay)

A challenged release is labelled once its maturity window closes. The window is configurable and defaults to 7 days (`groundtruth/labeler.py`).

| Label | Rule | Label timestamp |
| --- | --- | --- |
| 1, malicious | An OSV `MAL-` advisory covers that exact version, or npm replaced the package with its `0.0.1-security` holding package, within `publish + maturity` | Earliest of advisory `published` / holding-package publish time |
| 0, benign | Neither happened by `publish + maturity` | `publish + maturity` |
| pending | Window still open, nothing found yet | none |

**A prediction scores only if it was committed strictly before the label timestamp.** The commit time is the validator's receive time, recorded in the hash-chained ledger and anchored on chain, never a time the miner claims.

### Deliberately not used as labels

PyPI deletions and npm unpublishes are not labels. A package's own author can trigger both, so a miner who is also the publisher could flag its own package, delete it, and manufacture a "correct" positive. Only third parties can create a positive label: OpenSSF/OSV reviewers and the npm security team. This closes the label-poisoning attack described in docs/AUDIT.md.

### Advisory sync

The validator syncs `MAL-` advisories incrementally from `osv-vulnerabilities.storage.googleapis.com/<eco>/modified_id.csv`, newest first. It only fetches entries modified after its cursor and indexes them in SQLite by (ecosystem, normalised name, version). `api.osv.dev/v1/query` is the point-lookup fallback.

## Replay sets (benchmark only)

`groundtruth/replay.py` seals a set before any miner sees it:

- a public manifest of items, without labels;
- `commitment = sha256(canonical({set_id, salt, labels}))`;
- the private sealed file under `$WARDMOTH_HOME/replay/`, never committed.

After scoring, revealing the salt and labels lets anyone check them against the commitment.

**Replay never pays emissions.** Its answers are already public: OSV has the advisories and the registries have deleted the malicious releases. A miner that looks answers up would ace it. Replay measures detector skill and powers the Replay Lab. Only live rounds, where the label does not exist yet at commit time, feed weights.

### Bittensor-ecosystem replay set: `bittensor-2025-2026`

Manifest: [`docs/replay/bittensor-2025-2026.manifest.json`](replay/bittensor-2025-2026.manifest.json). It has 153 items: 45 malicious versions and 108 benign. Commitment: `b971828eaae1d3eba53151c23c5543a27cec9a41fb94dd429eb607da09a89252`.

Malicious items are every Bittensor-themed PyPI advisory we could verify in the OpenSSF malicious-packages data, fetched live from the OSV export:

| Advisory | Package | Published | What it did (per the advisory) |
| --- | --- | --- | --- |
| MAL-2025-47748 | `bitensor-cli` 9.9.0 | 2025-09-26 | Typosquat of `bittensor-cli`, reported by ReversingLabs |
| MAL-2026-53 | `gztensor-cli` 0.0.1 to 0.1.2 | 2026-01-05 | Clone of the Bittensor library; malicious code added from 0.1.1; key collection, Go infostealer and backdoor |
| MAL-2026-162 | `btcli-security` 1.1.0 to 1.1.2 | 2026-01-08 | Clone of `bittensor-cli` that saves keys in plaintext and installs a backdoor (C2 domain `bitensor.xyz`) |
| MAL-2026-54, -99 | `lium-4-96`, `testingpy` | 2026-01 | Same campaign |
| MAL-2026-3402 | `python-bittensor-config-v2` | 2026 | Bittensor-themed |
| MAL-2026-5292, -5311, -5312, -5330, -5331, -5680 | `bittensor-burn*`, `bt-burn-watch` | 2026-06 | "Burn-rate monitor" whose native module sends clipboard contents to Telegram |
| MAL-2026-5457, -5489 | `tao-subnet-metrics`, `bittensor-emission-tracker` | 2026-06 | Same family |

Benign items are every non-yanked release of `bittensor`, `bittensor-cli`, `bittensor-wallet`, `async-substrate-interface`, `bittensor-commit-reveal` and `bittensor-drand` uploaded between 2025-09-01 and 2026-07-31.

**The set is metadata-only.** PyPI deleted every malicious artifact, and deps.dev and the PyPI JSON API no longer list those releases, so their upload times are gone too. To keep artifact availability from leaking labels, no item gets a tarball URL or publish time. Miners see ecosystem, name and version only. This tests name-level signals such as typosquatting and impersonation, not code analysis.

### The two incidents named in the brief

| Brief | What the data shows (checked 2026-12-11) |
| --- | --- |
| "March 2026 `bittensor-wallet` 4.0.2 PyPI compromise" | **Not found.** There is no OSV/OpenSSF advisory for `bittensor-wallet` at any version. PyPI's release list for `bittensor-wallet` goes 4.0.1 (2025-10-28), then 4.1.0 (2026-05-28), with no 4.0.2, and deps.dev agrees. A release that was uploaded and then deleted would also be missing, so the gap is consistent with the brief but proves nothing. With no advisory and no artifact, there is nothing honest to replay, so it is not in the set. |
| "August 2025 typosquats of `bittensor` (e.g. `bitensor`)" | `bitensor` returns 404 on PyPI and has no OSV entry. The closest verified record is **`bitensor-cli` 9.9.0 (MAL-2025-47748, published 2025-09-26)**, which is in the set. |

### Lead time

Lead time, meaning how long before the public report the network flagged a release, needs the upload time. For the historical items above that time is gone, so we do not claim a number for them. Live rounds record the exact registry publish time, our commit time and the label time, so the Replay Lab reports real lead times for releases the network itself caught.
