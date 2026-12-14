# Hostile audit

Written from the position of someone trying to earn emissions without skill, or to hurt the subnet, after reading the code. Each finding says what the attack is, whether it works, and what was done. "Open" means it still works to some degree.

Status key: **fixed** (changed because of this audit, with a test where practical), **held** (the design already stops it, evidence given), **open** (not solved; described plainly).

## Incentive attacks

| # | Attack | Status | Notes |
| --- | --- | --- | --- |
| 1 | Always-flag spammer | held | Proper rule against the best constant guess: skill ≤ 0, weight 0. Proven in `tests/test_scoring.py`; not yet measured live ([ATTACKS.md](ATTACKS.md)). |
| 2 | Always-safe lazy miner | held | Same. A confident miss costs 4× a false alarm. |
| 3 | Copy a public answer later (leech), including copying a stage-0 answer at a later stage | **fixed** | Originality was first measured per stage, so copying at stage 1 earned full credit. It is now measured against every earlier answer for the release, using each miner's claim time. `test_cross_stage_copier_gets_no_credit_and_does_not_hurt_source`. |
| 4 | Sybil twin: second hotkey runs the honest model with noise | held, watch | Near-duplicates earn no positive credit; a noisy copy loses to its source under a proper rule. The twin miner is in the experiment; whatever it earns will be reported in ATTACKS.md. |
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
| 22 | API data leakage before the deadline | **was wrong, fixed** | The verdict endpoints held answers back, the ledger endpoint did not. See finding 37. |
| 23 | Single validator is a central point | open | Today one validator runs the sampling and scoring. A second validator would sample different releases and disagree. Multi-validator consensus needs a shared sampling seed (for example derived from a block hash) and is future work. |

## Found by running it

- **Honest miner crashed on extreme features.** A rare feature with a tiny training spread produced a standardised value near −785, which overflowed the evidence field, so the miner abstained on about a fifth of releases. Fixed by clipping standardised features to ±4 in training and inference and clamping evidence weight; `tests/test_model.py`. The 37 failed answers stay in the validator's record; the experiment's affected items are mentioned in ATTACKS.md.
- **Training set is npm-only.** PyPI removes nearly all malicious releases, so no PyPI positives could be collected within the safe-download rules. The detector's PyPI behaviour is therefore unvalidated on positives. See [DETECTOR.md](DETECTOR.md).

## Two-stage settlement (second pass, 2026-12-12)

The provisional and day-7 settlement was audited after it was written, with the localnet experiment running.

| # | Attack or fault | Status | Notes |
| --- | --- | --- | --- |
| 24 | A late advisory punishes the miner that was right: flagging reads as a false alarm, "safe" reads as correct | **fixed** | Day-7 settlement relabels and rescores the round and corrects each average by α × (final − provisional). `tests/test_settlement.py`, named scenario in ATTACKS.md. |
| 25 | Get paid on a provisional score that later turns out wrong | open | Weights set before settlement are not clawed back. The correction only moves later weights. |
| 26 | Deregister before day 7 to escape a negative correction | open (bounded) | The new key starts at zero with three rounds of probation and pays the registration burn. |
| 27 | The validator corrects twice, or half, after a crash | **fixed** | Scores, averages and round membership change in one database transaction; a settled round is never settled again; a missing ledger entry is written on the next pass. |
| 28 | A broken advisory sync at day 7 freezes late labels out | **fixed** | A round is not settled until the index has synced successfully after its window closed. |
| 29 | A failed download of one advisory is skipped for good, because the sync cursor moves past it | **fixed** | Any answer other than 200 or 404 now aborts the sync, which is retried. |
| 30 | npm rate-limits the takedown check and the release is labelled benign | **fixed** | Only 200 and 404 are evidence; anything else delays the label. |
| 31 | The advisory is newer than npm's takedown, so answers given after the takedown still counted | **fixed** | The registry was only asked when no advisory existed. It is now asked in both cases and the earlier time is the label time. A release positive at 12 h can never get a later time at day 7. |
| 32 | npm's holding package appears in the feed as a new release and is labelled malicious; an old takedown marks a later release | **fixed** | Holding versions are not admitted; a takedown older than the release is ignored. Both happened in the experiment; neither had a challenge that counted. |
| 33 | Rounds never close: an advisory arriving after 12 h leaves a waiting release benign, so three positives are never reached | **fixed**, changes a definition | Until a release joins a round, a newly arrived advisory updates its provisional label. "Provisional" therefore means what was known when the round closed, not exactly at hour 12. |
| 34 | A round waiting for positives rescores the whole growing pool every minute and stalls the validator | **fixed** | Positives are counted first; nothing is scored until there are enough. |
| 35 | An advisory published after day 7, or withdrawn after settlement | open | Never applied. Settlement happens once. |
| 36 | The validator operator alters labels | open (detectable) | Every label and change is in the hash-chained ledger with its sources, which anyone can compare with OSV. `scripts/audit_rounds.py` checks the arithmetic, not the advisories. |

### Found by running it, during the same pass

- **A miner froze when the chain did not answer.** The allow-list was refreshed with a blocking chain query inside the request loop. The localnet's honest miner stopped answering for hours. It is now refreshed on a background thread, and a hung RPC leaves the last list in place (`tests/test_transport_limits.py`).
- **One hung miner could make every miner look absent.** All miners shared one capped connection pool, and timeouts applied per read, not in total. Each miner now has its own limit of 32 requests in flight, every request has a total deadline, and answers over 64 KiB are refused.

## Synthetic challenges and the live round (third pass, 2026-12-13)

| # | Attack or fault | Status | Notes |
| --- | --- | --- | --- |
| 37 | Read other miners' live answers from `/v1/ledger`, which published each prediction the moment it arrived, and answer just inside the deadline | **fixed** | Finding 22 was wrong. Nothing written after a still-open challenge is published or signed until its deadline passes (`tests/test_ledger_seal.py`). |
| 38 | Constant miners answer first and take the originality credit from everyone near them, so honest miners never earn | **fixed** | Seen on testnet round 1, where the copier's instant 0.5 discounted the honest miner. Only miners with skill in the round now count as earlier sources (MECHANISM.md section 4). A miner with weak but positive skill can still discount later duplicates. |
| 39 | Match the public mutation templates string for string (`overfit`) | **mitigated, not solved** | Offline on 200 variants of unseen releases: on public templates the cheat scored +0.64 and the honest miner +0.20; on private templates +0.04 and +0.03. The testnet validator builds only from private templates. Those results say the cheat no longer wins, and also that the honest detector barely does anything on them. |
| 40 | Learn the private templates from the revealed artifacts | open | Every miner receives each artifact and later its label, so a determined miner builds a training set of exactly what the validator uses. Templates rotate daily within a small pool; a validator must keep writing new ones. |
| 41 | **Version-diff attack:** index the public feed, find the release a variant was cloned from, and classify only what was added | **found a leak, built the attacker; still open** | On single-release variants the attacker (`attacks/diff.py`) scored +0.47 against +0.27 for the honest detector. Variants are now refactored chimeras of three releases, and it scores +0.49 against +0.23 on the same templates, +0.32 against +0.14 on the templates testnet uses now. What bounds the damage is the weight rule (finding 56). |
| 42 | Send both a benign and a malicious variant of one base and compare them | held | Never done: one variant per base. |
| 43 | Count the cards: labels are revealed within a minute and the deck is balanced | open (small) | Deck size is random between 16 and 32, so only the last few draws of a deck lean one way. |
| 44 | Change a label after seeing the answers | held | The commitment is in the ledger before the challenge and inside the challenge id each answer signs. `audit_rounds` recomputes it (`test_a_swapped_label_or_a_hidden_reveal_fails_the_audit`). |
| 45 | The validator drops challenges whose answers hurt its favourite | mitigated | A void is recorded in the ledger; the audit fails above 5% voided. Restarts also void, so a validator has some room below that line. |
| 46 | The validator writes the challenges, knows the labels and tells its own miner | **open** | A single validator cannot be prevented from this. Synthetic rounds can pay at most 30% of miner emission (finding 56), which bounds what this is worth until real-world rounds exist. On testnet the validator and every miner are ours. |
| 47 | A benign label on a base release that is in fact malicious | open (bounded) | Bases are established releases (three or more versions), never a first release. |
| 48 | Synthetic challenges are recognisable, so a miner can run one detector for them and another for real releases | open | By design they are labelled. A miner that does this has no real-world skill, so it is held to the 30% of finding 56. |
| 49 | Learn the private template names from the published measurement file | **was wrong, fixed** | `synthetic-offline.json` listed private template names per variant, though the validator reveals them only as hashes. Names only, no code. Now written as `private`; earlier commits still hold the names. |
| 50 | Judge the detector on templates its author knows | open | The v2 analyser and the private templates have one author. No tuning step read the private templates, but this is not a blind test. Real releases are the independent check, and there v2 scores below v1 ([DETECTOR.md](DETECTOR.md)). |
| 51 | A long pause (laptop sleep, outage) makes the validator send every overdue re-check at once; miners cannot answer and are charged for missing | **was wrong, fixed** | Seen on testnet after a 10-hour sleep on 2026-12-13: many challenges got 0 of 6 answers. Now at most 8 are open at once and registry re-checks over 30 minutes late are dropped (`test_a_backlog_after_a_pause_is_not_fired_all_at_once`). The misses recorded in that burst stay in the ledger and the failure counts. |
| 52 | Two threads use the ledger at once and an append reuses a sequence number | **was wrong, fixed** | Seen twice in the testnet validator log: `UNIQUE constraint failed: ledger.seq`. Reads of the shared connection did not take the append lock, so `append` could see a stale head. The database refused the duplicate, so the chain stayed consistent and the challenge was lost. All reads now take the lock (`test_reads_from_other_threads_never_make_an_append_reuse_a_sequence_number`, which fails on the old code). |
| 53 | The supervisor reads the validator's heartbeat while it is being written, gets nothing and dies | **was wrong, fixed** | Seen on testnet at about 00:20 on 2026-12-14: bash aborted on the empty value. The services kept running; the snapshot publisher's loop started a new supervisor at 00:22. An empty read now counts as one failed health check. |
| 54 | A broken or crafted archive makes extraction raise an error no caller handles | **was wrong, fixed** | Found when one real registry download stopped a measurement run with `BadZipFile`. Callers treat `UnsafeArchive` as the refusal; a damaged zip or gzip stream, or a member placed under a file, raised something else. `extract` now turns all of them into `UnsafeArchive` (`tests/test_download.py`). |
| 55 | The validator submits weights more often than the chain accepts them | **was wrong, fixed** | About half the submissions showed as failed on the Network page: every 10 minutes against a limit of one per 100 blocks. Now every 25 minutes. |
| 56 | Earn a large share with no real-world skill, from synthetic challenges alone | **was open, fixed** | The documents said synthetic was at most 30% of weight. It was not: weight was the square of one combined average, and with no real-world round closed synthetic skill took 100% (a diff attacker far more than the honest miner). In an offline replay the diff attacker's share with no real-world round goes from 22 to 90% down to 6 to 27% ([ATTACKS.md](ATTACKS.md#the-synthetic-only-specialist)). Now the two pay from separate parts: synthetic at most 30% to everyone together, the rest only on a positive real-world average, unclaimed burned. Bound and proof in MECHANISM.md section 7, `tests/test_weight_guarantee.py`. |
| 57 | Score high by joining after a round's malicious releases and answering "safe" to the rest | **was open, fixed** | Skill was measured against the whole round's base rate, so this scored +1.0. Each miner is now compared with the best constant on the items it answered, and a round counts only for a miner sent at least half of it. |
| 58 | Get a positive real-world average by luck: many hotkeys, each flagging a random release | open (bounded) | With 3 malicious releases in 50, some hotkey is lucky. The floor and the three-round ramp limit what a lucky average pays ([ATTACKS.md](ATTACKS.md#the-synthetic-only-specialist)); only more real rounds remove it. |
| 59 | A day-7 correction lifting an average above zero out of rounds that never showed skill | **was open, fixed** | A round with a non-positive final score can no longer raise a real-world average above zero. |
| 60 | The reference miner raises false alarms on empty placeholder releases | **was wrong, fixed** | It called 90% of `0.0.0-stage` placeholders and name reservations malicious, about one benign release in six. Both detector paths now read the archive and answer benign with the reason ([DETECTOR.md](DETECTOR.md#releases-with-nothing-to-run)). |
| 61 | Show real-world skill by recognising empty releases, with no skill at malware | **was open, fixed** | Easy benign items in a round let a miner beat the best constant without detecting anything. They are now left out of scoring and listed in the ledger (`tests/test_inert.py`). The validator decides what is left out, so the auditor checks the list against the ledger and anyone can re-download the archives. |
| 62 | The reference miner's false alarms on live releases are too frequent to show real-world skill | open | 0.00029 per benign release against about 0.00015 a round can bear. Until a miner clears it, at least 70% of miner emission is burned ([MECHANISM.md](MECHANISM.md#what-the-burn-costs)). |
| 63 | Hide a payload in a README that `main` points to, so the package is called empty | **was wrong, fixed** | Found re-reading the new check, within an hour of writing it: Node runs whatever `main` names. Such a release would have been answered benign and never scored. A release is now inert only with no entry point, no script but `test`, and a `main` that names no file in it (`tests/test_inert.py`). A second package that loads a data file from this one is still this one's blind spot; that loader has code and is judged on it. |
| 64 | The MCP `check_package` tool returns less than it should | **was wrong, fixed** | A comment on the same line swallowed `assessment` and `miners_answered`, since the tool was written. Both are back and tested (`tests/test_mcp.py`). |
| 65 | The public round audit fails on honest data after a change of rules | **was wrong, fixed** | Found by running it on testnet after 14 December's change: rounds 1 to 5, closed under the earlier baseline, were recomputed with the new one and reported as violations. It also left out the cap on day-7 corrections. Each round now records its rules, and both the validator and the auditor use one correction formula. |

Also found and fixed in this pass: the dashboard misread long decimal numbers and showed an empty feed; the signed ledger head, signed hourly, could fall outside the published window; and the auditor recomputed synthetic rounds under the real-world family cap.

## Decision: the version-diff attack

Two things look alike and are not.

- **Diffing against the previous published version of the same package** is a legitimate technique. Real compromised updates have a previous version, and a miner that uses it is doing the job the subnet pays for.
- **Recovering the exact release a challenge was cloned from** works only because the challenge is a clone. No real malicious release has a clean twin of the same version to subtract. It is a **leak of the generator**: it pays for indexing the feed, which detects nothing in the real world.

**Not closed, and not measurably narrowed.** Variants are now spliced from three releases and refactored. Measured again, on the same templates the best attacker scored +0.47 before the change and +0.49 after ([ATTACKS.md](ATTACKS.md#found-a-leak-built-the-attacker)). What did change: a line-by-line diff no longer works, so an attacker needs to compare syntax trees, and holding the very releases a variant was built from, which now means indexing the registry's history, is worth about +0.06 on top of what an index of recent releases already gives. That is a small cost raised, not a hole shut.

Nothing cheap closes it. Any public release can be indexed, and rewriting every file does not stop matching on structure. So it stays open and bounds what the synthetic pool may be used for: it pays at most 30% of miner emission, all miners together, and no more than that to anyone without a positive real-world average (finding 56). The measurement should be repeated with stronger classifiers before the synthetic pool is trusted on a subnet with outside miners.

## What this audit did not cover

Formal verification of the scoring rule, load testing, the Bittensor chain, and the third-party registries and feeds. Findings 11 to 13, 23, 25, 26, 40, 41 and 46 are the ones a determined operator would work on first.
