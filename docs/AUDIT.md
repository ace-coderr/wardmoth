# Hostile audit

Written from the position of someone trying to earn emissions without skill, or to hurt the subnet, after reading the code. Each finding says what the attack is, whether it works, and what was done. "Open" means it still works to some degree.

Status key: **fixed** (changed because of this audit, with a test where practical), **held** (the design already stops it, evidence given), **open** (not solved; described plainly).

## Incentive attacks

| # | Attack | Status | Notes |
| --- | --- | --- | --- |
| 1 | Always-flag spammer | held | Proper rule against the best constant guess: skill ≤ 0, weight 0. Measured in [ATTACKS.md](ATTACKS.md). |
| 2 | Always-safe lazy miner | held | Same. A confident miss costs 4× a false alarm. |
| 3 | Copy a public answer later (leech), including copying a stage-0 answer at a later stage | **fixed** | Originality was first measured per stage, so copying at stage 1 earned full credit. It is now measured against every earlier answer for the release, using each miner's claim time. `test_cross_stage_copier_gets_no_credit_and_does_not_hurt_source`. |
| 4 | Sybil twin: second hotkey runs the honest model with noise | held, watch | Near-duplicates earn no positive credit; a noisy copy loses to its source under a proper rule. Measured by the twin miner in the experiment. If the twin earns anything, it is in ATTACKS.md. |
| 5 | Read OSV, back-date the claim, answer late | held | Receive time is stamped by the validator and anchored on chain; an answer at or after `label_ns` is ignored. The late miner is in the experiment. |
| 6 | Cherry-pick easy items by abstaining | held | Skill is normalised over every item the miner was sent; abstentions beyond 20% are charged. |
| 7 | Late joiner penalised for items issued before it existed | **fixed** | Each miner is judged only on challenges it was sent, with its own denominator. `test_late_joiner_judged_only_on_items_it_was_sent`. |
| 8 | Burn-fallback paying the owner | **fixed** (design) | Read in `run_coinbase.rs`: miner incentive to owner hotkeys is burned or recycled, so the empty-round fallback `{owner: 1.0}` pays nobody. The earlier wording implied the owner would profit; corrected in MECHANISM.md. |
| 9 | Steer which releases are scored: force-submit chosen releases through `/v1/check?submit=1` | **fixed** | On-demand releases were admitted outside the sampling and rate limit and were eligible for rounds, so a caller could pick the test set, or submit an old release whose label was already public. They are now marked `source='api'`, still challenged and shown, but never scored. |
| 10 | A campaign or a monorepo burst dominates a round | **fixed** | Per-family cap (5 releases per scope or longest name token per round), chosen by hash so selection cannot depend on the label. `tests/test_families.py`. Hash choice is deterministic and public, so a publisher can grind names to be the kept ones, but only five per family count. |
| 11 | Self-dealing: publish malware under many unrelated names, flag it, get it labelled | open (bounded) | Needs a third party to label it, which bans the account, and each fresh account and name costs effort. Bounded, not eliminated. |
| 12 | Label poisoning: get a benign rival's package labelled malicious | open (bounded) | Labels come only from OpenSSF/OSV reviewers and the npm security team. Registry deletions and unpublishes do not count. Residual risk is a bad third-party report. |
| 13 | Miners that are better than the labels are scored wrong on what only they caught | open | Inherent in third-party ground truth. |
| 14 | Weight copying by another validator | held | v11 `SetWeights` uses timelocked commit-reveal. |

## Protocol and infrastructure

| # | Attack | Status | Notes |
| --- | --- | --- | --- |
| 15 | Replay or forge a btauth/1 request; swap the receiver | held | Freshness window, nonce store, receiver binding, signature over the body hash (`tests/test_protocol.py`). |
| 16 | Forge or edit ledger history | held, with a gap | Entries are hash-chained, answers carry miner sr25519 signatures, the head is signed and committed on chain. The gap: between anchors (hourly by default) the validator could rewrite its own database before the next anchor. Third parties can mirror `/v1/ledger` to close it; the dashboard verifies chains in the browser. |
| 17 | Hostile archive: path traversal, symlinks, zip or tar bombs, huge files | held | Hard caps (25 MB download, 4000 files, 8 MB per file, 120 MB unpacked, ratio 200), path and link rejection, extraction in a temp directory that is deleted, nothing executed (`tests/test_download.py`). |
| 18 | Regex denial of service from crafted package text | mitigated | Analysed text is capped per file (2 MB) and by a total scan budget per package. The patterns have not been fuzzed for catastrophic backtracking, so a crafted file could still slow one analysis; the miner abstains on timeout. |
| 19 | Slow analysis piles up threads on a miner | open | `asyncio.wait_for` returns on timeout but the worker thread keeps running. A validator that sends slow-to-analyse releases could exhaust a miner. Only allow-listed validators can send challenges, which limits who can try. |
| 20 | Rogue validator asks a miner to fetch attacker URLs | mitigated | Miners answer only validators on an allow-list (permit plus a stake floor, or explicit hotkeys). On a young subnet every neuron may hold a permit, so production deployments should pass `--allow-validator`. The downloader refuses anything but HTTPS from `registry.npmjs.org` and `files.pythonhosted.org`, with no redirects, and checks integrity hashes when supplied. |
| 21 | DoS on the on-demand check queue | mitigated | 30 requests a minute globally, deduplicated for an hour, read-only otherwise. There is no per-client limit; behind a proxy that should be added. |
| 22 | API data leakage before the deadline | held | Miner answers are published only after their challenge deadline. |
| 23 | Single validator is a central point | open | Today one validator runs the sampling and scoring. A second validator would sample different releases and disagree. Multi-validator consensus needs a shared sampling seed (for example derived from a block hash) and is future work. |

## Found by running it

- **Honest miner crashed on extreme features.** A rare feature with a tiny training spread produced a standardised value near −785, which overflowed the evidence field, so the miner abstained on about a fifth of releases. Fixed by clipping standardised features to ±4 in training and inference and clamping evidence weight; `tests/test_model.py`. The 37 failed answers stay in the validator's record; the experiment's affected items are mentioned in ATTACKS.md.
- **Training set is npm-only.** PyPI removes nearly all malicious releases, so no PyPI positives could be collected within the safe-download rules. The detector's PyPI behaviour is therefore unvalidated on positives. See [DETECTOR.md](DETECTOR.md).

## What this audit did not cover

Formal verification of the scoring rule, load testing, the Bittensor chain, and the third-party registries and feeds. Findings 11 to 13 and 23 are the ones a determined operator would work on first.
