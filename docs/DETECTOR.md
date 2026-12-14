# The honest miner's detector

This is the reference miner shipped with Wardmoth: static analysis of the package contents, plus a small logistic model. It exists to be a **baseline for miners to beat**, not a finished product. It is npm-only; read the caveats before the numbers.

There are two versions, and every answer is tagged with the one that produced it (the model tag the miner signs):

| Version | Reads | Used for |
| --- | --- | --- |
| **v1** | pattern counts over the code, plus name and registry features | registry releases; all testnet rounds 1 to 3 |
| **v2** | the JavaScript syntax tree: capabilities and how they combine, plus the same name and registry features | synthetic challenges, from the upgrade after round 3 |

## Detector v2: capabilities

`subnet/miner/capability.py` parses each script with [tree-sitter](https://tree-sitter.github.io/) and never runs it. It follows names through a file and asks:

- where sensitive data comes from (the whole environment, secret-named variables, credential and key paths, the machine's identity) and whether it reaches a network call;
- whether anything decoded or downloaded reaches `eval`, `Function` or a shell;
- which of this happens in files an install hook runs, following `require` edges;
- whether module names, commands or addresses are assembled from encoded pieces (they are folded back first), and whether there are start-up entries, shell downloads, bare-IP or request-collector addresses, or clipboard rewriting around wallet addresses.

Each capability starts with a prior weight written from how install-time malware works in general. Training adjusts the weights but can never make a capability lower the score, so a behaviour no training family shows still counts. The detector imports nothing from the challenge generator or the validator, and a test enforces that.

### Held-out results

These were measured on variants built from **one release each**, as testnet's were until 14 December 2026. Variants are now spliced from three releases and refactored, and v2 reads them less well: **+0.230** on private set 1 and **+0.139** on the set testnet uses now, offline on 179 variants each ([ATTACKS.md](ATTACKS.md#found-a-leak-built-the-attacker)).

Training and every choice of setting used variants of the **public** templates built on one half of the base releases, choosing by leaving one public family out at a time. The chosen settings stay close to the prior weights (L2 300) and leave the real releases out of the synthetic model. The test variants are built on the other half of the bases. Scores are the validator's own skill: above zero beats the best constant guess. Run once; `scripts/detector_v2.py`, numbers in [DETECTOR_V2_METRICS.json](DETECTOR_V2_METRICS.json).

**Private templates** (229 variants, 114 malicious). No training or tuning step read them, and the testnet validator builds only from these:

| Answerer | Skill | Caught | False alarms |
| --- | --- | --- | --- |
| **v2** | **+0.158** | 64 of 114 | 2 of 115 |
| v1 (before) | +0.081 | 72 of 114 | 39 of 115 |
| v2 weights trained on real releases only | +0.043 | 71 of 114 | 41 of 115 |
| template matcher | +0.022 | 114 of 114 | 115 of 115 |
| spammer | -0.068 | 114 of 114 | 115 of 115 |
| always-safe | -3.234 | 0 of 114 | 0 of 115 |

**Each public family left out in turn:**

| Family held out | Variants (malicious) | v1 | v2 | template matcher | spammer |
| --- | --- | --- | --- | --- | --- |
| sends environment or identity out at install | 91 (53) | +0.04 | +0.89 | +0.58 | -0.03 |
| runs hidden code | 57 (18) | -0.03 | +0.26 | +0.38 | -0.28 |
| downloads through a shell at install | 58 (20) | -0.15 | +0.91 | +1.00 | -0.23 |
| lookalike name with an install hook | 57 (20) | +0.11 | +0.93 | +0.55 | -0.22 |

**Real npm releases**, both versions trained and tested on the same 1,001 releases that could still be read:

| Split | v1 skill, recall, false alarms | v2 skill, recall, false alarms |
| --- | --- | --- |
| Newest quarter held out (251, 54 malicious) | **+0.86**, 87%, 2.0% | +0.70, 63%, 2.5% |
| Name families held out (253, 58 malicious) | **+0.80**, 86%, 2.1% | +0.78, 88%, 5.6% |

How to read this, including what is against v2:

- **v2 is worse than v1 on real releases,** so v1 still reads registry releases. That choice was made after seeing this table.
- **On unseen private templates v2 is still weak:** it misses 44% of the malicious variants. It roughly doubles v1's score mainly by not raising false alarms.
- **It caught none of the "runs hidden code" family at the 0.5 threshold** when that family was left out; its positive score there comes from ranking them higher, not from flagging them.
- **This is not a blind test.** The private templates and the analyser have the same author. The analyser's list of behaviours is general, but its author knew what the private set was meant to cover. The public-family figures are weaker evidence still: the analyser was checked for bugs on those templates.
- The template matcher knows every public template, including the one held out, so it is a cheat in that table rather than a fair rival.

## Detector v1

### What it does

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

## Releases with nothing to run

A `0.0.0-stage` placeholder, or a name held with a `package.json` and a README, has no code in it. The model reads only names, metadata and code, so a new name with no repository looks to it like the start of an attack: it called **90% of these releases malicious**. Both detector paths now check the archive first ([`feeds/inert.py`](../feeds/inert.py)) and answer 0.001 with the evidence signal `no_executable_code` and the reason "nothing to run: only package.json and documentation, with no install hook, command or dependency".

Measured on every benign release (not labelled malicious) that the reference miner answered on testnet and in the localnet experiment, with its answer at the time as "before" (`python -m scripts.measure_inert`, [results](attack-run/false-alarms.json)). 368 of 2,221 are inert, 361 of them `0.0.0-stage`.

| Benign releases | Said malicious (0.5 or more) | Mean false-alarm loss | Best score a real round could then show |
| --- | --- | --- | --- |
| All 2,221, before | 16.8% | 0.0082 | −63 |
| All 2,221, after | 1.9% | 0.0010 | −7.0 |
| The 2,148 the registry still serves, before | 15.6% | 0.0076 | −58 |
| The same 2,148, after | 0.23% | 0.00024 | −0.9 |
| In a round after: inert ones left out, 1,780 | 0.28% | 0.00029 | −0.9 |

The 73 releases that have since been removed cannot be checked and keep their old answer in the first two rows. The last column assumes every malicious release is caught with certainty, at the measured share of malicious releases; a round can bear a mean false-alarm loss of about 0.00015 ([MECHANISM.md](MECHANISM.md#what-the-burn-costs)). **So the reference detector's false alarms are about thirty times cheaper on the releases that can still be checked, and still about twice too expensive** to show positive skill on live traffic.

## PyPI

The model was not trained on PyPI and PyPI is not scored. Applied to 740 benign PyPI releases it flags 1.4% at 0.5 and 0.4% at 0.8. That is a false-alarm sanity check only: with no PyPI positives, nothing here says how well it detects malicious PyPI releases.

## Replay Lab

The sealed replay set is made of PyPI names with no artifacts. A name-only variant (name features, npm-trained, replay names excluded) gets ROC AUC 0.65 on it. This is a weak transfer test of name-level signals and says nothing about the code analysis above.

## What would make it better

More positives from live rounds (every closed round adds labelled, time-ordered, uncensored examples), a retrain on those, and miners that bring different signals: maintainer-graph features, behavioural sandboxes, LLM review. The subnet's job is to pay the ones that turn out to be right and different.
