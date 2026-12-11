# The honest miner's detector

This is the reference miner shipped with Wardmoth: static analysis of the package contents, plus a small logistic model. It exists to be a **baseline for miners to beat**, not a finished product. It is npm-only; read the caveats before the numbers.

## What it does

For each challenge it downloads the tarball through the hostile-archive-safe downloader (caps on size, file count and compression ratio; path traversal, symlinks and special files rejected; nothing is installed, imported or executed), reads text files, and extracts features:

- **Name:** edit distance to popular package names (typosquat), extending a popular name, being a popular name.
- **Registry metadata:** first release of the name, install-time hooks and whether they run code, version jumps, missing source repository, provenance attestation, release history length, project age, dependency count.
- **Code:** process spawning, `eval`, decode-and-run, network and DNS calls, exfiltration hosts, environment dumps, host fingerprinting, secret paths, crypto and wallet patterns, persistence, download-and-execute, raw IP addresses in quotes, base64 blobs, entropy, binaries, `.pth` files.

A pure-Python L2-regularised logistic model (`subnet/miner/model.py`) turns them into a probability, shifted from the balanced training mix to a 2% live prior. Every answer carries evidence: the strongest signed contributions and the pattern hits with file names. Standardised features are clipped to ±4, after a live run showed a rare feature otherwise producing a −785 contribution and crashing the miner (`tests/test_model.py`).

Training and evaluation: `scripts/build_training_set.py`, `scripts/train_detector.py`. The data files stay out of the repository; the model is `subnet/miner/data/model.json`, the numbers are `docs/DETECTOR_METRICS.json`, and data sources and licences are in `subnet/miner/data/SOURCES.md`.

## The data, and why it is biased

| | Rows | Source |
| --- | --- | --- |
| Malicious (npm) | 232 | OSV `MAL-` advisories whose release is **still downloadable** from npm; one version per advisory; at most 12 per name family. 192 distinct families, published 2021-09 to 2026-12-10. |
| Benign (npm) | 806 | Releases from the npm change feed published 10 to 60 days before collection (2026-10-12 to 2026-11-27) with no advisory. |
| PyPI | 0 for training | No malicious PyPI release was downloadable: of 57 recent PyPI advisories, 2 still were. 740 benign PyPI releases were collected, but only for a false-alarm check. |

These samples were not drawn the way live traffic is, and that matters more than any metric:

- **Survivorship.** The malicious rows are the ones npm has not removed. Fast-removed, high-impact malware is under-represented; slow-to-detect or low-profile malware is over-represented.
- **Selection by type.** The positives are 40% first releases and 40% have install hooks; the negatives are 3% and 1%, because most registry changes are updates to existing packages. Features such as `m_first_publish`, `m_install_hooks` and project age therefore separate the classes partly because of how the samples were drawn, not only because of what malice looks like.
- **Different eras.** Positives span five years; negatives are six weeks. Code style, tooling and registry practice drift.
- **Label noise.** A benign row only means "no advisory yet". Some are malicious and unreported.
- **Campaigns.** Even capped at 12, clone families dominate the positives (for example `baileys` forks).

## Held-out results

Both evaluations are strictly out-of-sample; thresholds are not tuned on the test rows. The test mix is about 22% malicious. Real traffic is closer to 1 to 2%, so the last column re-computes precision at a 2% live prior from the test recall and false-alarm rate.

| Split | Test rows (malicious) | ROC AUC | Avg. precision | Red-flag count baseline AUC |
| --- | --- | --- | --- | --- |
| Time (newest 25% of each class held out) | 260 (58) | 0.990 | 0.967 | 0.753 |
| Family (a quarter of name families held out) | 279 (66) | 0.964 | 0.925 | 0.667 |

| Split | Threshold | Recall | False-alarm rate | Precision, test mix | Precision at 2% live prior |
| --- | --- | --- | --- | --- | --- |
| Time | 0.5 | 0.76 | 2.0% | 0.92 | **0.44** |
| Time | 0.8 | 0.67 | 0.5% | 0.98 | 0.73 |
| Time | 0.95 | 0.31 | 0.0% | 1.00 | 1.00 |
| Family | 0.5 | 0.77 | 1.4% | 0.94 | **0.53** |
| Family | 0.8 | 0.65 | 0.9% | 0.96 | 0.59 |
| Family | 0.95 | 0.45 | 0.5% | 0.97 | 0.66 |

How to read this:

- The AUC values are high partly because of the sampling above. **They are not an estimate of performance on live npm traffic.** The live scored rounds, and the measured emission shares in [ATTACKS.md](ATTACKS.md), are the evidence that counts.
- At the threshold a user would want for blocking (0.8), a hit is right about 6 times in 10 to 7 times in 10 at a 2% live prior, on these samples. The 0.95 time-split row has zero false positives in only 202 benign test rows, which cannot support a live precision of 1.00.
- With 58 to 66 malicious test rows, each metric carries a wide interval. Differences of a few points between rows are noise.
- The strongest weights are decoding payloads, exfiltration hosts, missing provenance, install hooks and first releases (`docs/DETECTOR_METRICS.json` lists all of them).

## PyPI

The model was not trained on PyPI and PyPI is not scored. Applied to 740 benign PyPI releases it flags 1.4% at 0.5 and 0.4% at 0.8. That is a false-alarm sanity check only: with no PyPI positives, nothing here says how well it detects malicious PyPI releases.

## Replay Lab

The sealed replay set is made of PyPI names with no artifacts. A name-only variant (name features, npm-trained, replay names excluded) gets ROC AUC 0.65 on it. This is a weak transfer test of name-level signals and says nothing about the code analysis above.

## What would make it better

More positives from live rounds (every closed round adds labelled, time-ordered, uncensored examples), a retrain on those, and miners that bring different signals: maintainer-graph features, behavioural sandboxes, LLM review. The subnet's job is to pay the ones that turn out to be right and different.
