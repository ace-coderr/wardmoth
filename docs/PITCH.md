# Wardmoth: the pitch

**One question, answered by a market: is this release malicious, and how sure are you?**

## Scope

Wardmoth **scores npm**. PyPI is monitored (feed, challenges, dashboard) but not scored: almost every malicious PyPI release is removed within hours, so there is nothing downloadable to train or validate on. We say so rather than imply otherwise.

## The problem

Supply-chain malware lands as an ordinary release and is installed in the gap before anyone reports it. Measured on 2026-12-11, npm publishes about 400,000 registry changes a day, of which roughly 2% are the first release of a new name. Defenders have a few feeds and a few vendors. Attackers adapt to whatever those do.

### Incident context (not used as labels)

Two published incidents show the shape of the threat in the Bittensor ecosystem. Both are **PyPI** incidents, they are **not** ground-truth labels in Wardmoth, and nothing is scored on them: neither has an OSV or OpenSSF advisory, and neither artifact can be retrieved.

- **August 2025, typosquats.** GitLab's Vulnerability Research team reported five PyPI packages imitating `bittensor` and `bittensor-cli` (`bitensor` 9.9.4 and 9.9.5, `bittenso` 9.9.5, `bittenso-cli` 9.9.4, `qbittensor` 9.9.4), all uploaded within 25 minutes on 2025-08-06. A tampered staking function moved a user's whole wallet balance to a hard-coded address without a prompt. PyPI removed them the same day, about 12 hours after upload, on the post's own timeline. ([GitLab, 2025-08-06](https://about.gitlab.com/blog/gitlab-uncovers-bittensor-theft-campaign-via-pypi))
- **March 2026, `bittensor-wallet` 4.0.2.** StepSecurity reported a backdoor in the Rust extension of the PyPI release (not in the GitHub source) that encrypted decrypted wallet keys and sent them out over three channels, including DNS tunnelling. It was live for about 48 hours before the release was yanked. ([StepSecurity, 2026-03-17](https://www.stepsecurity.io/blog/bittensor-wallet-4-0-2-compromised-on-pypi---backdoor-exfiltrates-private-keys))

Both accounts are the vendors' own reports, read in full on 2026-12-11 and not independently reproduced. Both show the same gap Wardmoth targets: hours to days between publication and removal.

Separately, OpenSSF advisories do exist for other Bittensor-themed PyPI packages (`bitensor-cli`, `gztensor-cli`, `btcli-security` and a "burn monitor" family). They make up the Replay Lab's name-level set ([GROUNDTRUTH.md](GROUNDTRUTH.md)); that set is a benchmark and pays nothing.

## Why a subnet

- **Verifiable answer, delayed.** The truth arrives later from third parties (OSV malicious-packages advisories, registry takedowns). No one can fake or edit it, which is the property an incentive mechanism needs.
- **Diversity pays.** Static analysis, behavioural heuristics, maintainer-graph models and LLM review all fail differently. A scoring rule that rewards being right *and different* makes the network better than any one of them.
- **Early beats right-eventually.** Re-check stages and stage weights pay for catching a release in its first minutes, which is the only time detection matters.

## Where the value is: the tail

Most malicious releases are named almost at once. Of the 180 malicious npm versions published since the testnet validator started on 13 December, **121 (67%) already had an advisory or a takedown within two minutes** of publication. Over a longer record, the 3,430 published between 9 November and 9 December (old enough for their advisories to have arrived), 72% were named within two minutes and 78% within ten. Nobody needs a model for those: a lookup in the public advisory feed answers them, and Wardmoth does not count them, because a miner cannot be first to an answer that is already public.

What is left is the tail, and it is long. Of the 953 that were not named within two minutes, the median wait was 2.5 days; 62% waited more than a day and 36% more than five. In that time the release can be installed and no feed says it is bad. A verdict before the label is worth something to a user there, and it is the only place a miner can earn on this subnet.

The tail also sets how fast the subnet can prove anyone: the real-world gate counts only releases from it, and about 1.4 distinct ones a day reached the validator's sample until 17 December (about 2.2 with the selection added that day, if it never stopped), so the gate was still closed at the hackathon's second checkpoint and is closed now, with 4 of the 20 on 31 December ([MECHANISM.md](MECHANISM.md#what-the-burn-costs) has the arithmetic and what was changed to speed it up). The numbers are in [gate-projection.json](attack-run/gate-projection.json) and [malicious-releases.json](attack-run/malicious-releases.json), rebuilt by `scripts/measure_gate_projection.py` from public advisories.

## The mechanism in four lines

Proper score, a miss costs four false alarms. Skill measured against the best constant guess, so spam and laziness score at or below zero. Originality across stages and hotkeys, so copies earn nothing and do not hurt their source. Moving average with a probation of three rounds, so a new key cannot snipe.

Measured, not argued: five cheating miners run against the honest one on live npm releases, and the emission share each earns is recorded in [ATTACKS.md](ATTACKS.md) once the experiment's rounds have closed. Judges can break it in the Attack Lab, or run `scripts/attack_experiment.sh` themselves.

## What exists today

- Validator, miner, scoring, hash-chained ledger anchored on chain, signed prediction commitments (`btauth/1`).
- Live npm (scored) and PyPI (monitored) feeds, an OSV label pipeline, and a sealed name-level replay benchmark with a commit-reveal answer key.
- A static-analysis honest miner with an npm-trained model; its held-out metrics, with their sampling caveat, are in [DETECTOR.md](DETECTOR.md). It is a baseline for miners to beat.
- Public API, MCP server (stdio and HTTP) with independent commitment verification, and a dashboard that recomputes the ledger hash chain in your browser.
- Testnet subnet, validator and miners kept live through judging ([DEPLOY.md](DEPLOY.md)).

## Market and go-to-market

**Buyers.** Engineering teams that install dependencies automatically, CI platforms, internal registries and mirrors, and AI coding agents that run `npm install` and `pip install` on their own. The last group is new and growing: an agent has no instinct for typosquats, and an MCP tool that answers in a second fits where it already works.

**Path.**
1. Free: the public API, the dashboard and the MCP server. Developers and agents adopt it because it costs nothing and explains itself. Coverage is npm; PyPI answers are shown but unscored.
2. Integrations: a GitHub Action and pre-install hook that fail a build above a chosen probability.
3. Paid, beyond emissions: higher rate limits and SLAs, private watchlists (alert me when any release matching my dependency graph scores above 0.5), an enterprise feed into SIEMs, and private mirrors that gate on the score. Revenue pays validators and miners in TAO through the subnet's normal mechanism, so the paid product and the incentive point the same way.

**Why it is sustainable without emissions.** The expensive part, labels, is free and third-party. The cost of running is one small machine and registry bandwidth. Demand is recurring: every new release must be judged once and every dependency graph re-watched.

## Honest weaknesses

- Label lag means early scores are provisional and corrected at day 7, rounds can take days to close because positives are rare, and some malicious releases are never labelled.
- The shipped detector is small and trained on a modest number of real malicious releases; it is a strong baseline for miners to beat, not a finished product.
- On a young subnet with few miners, originality credit is thin by construction.
- The real-world gate (20 malicious releases in 14 days, one per campaign) is closed: 4 of 20 on 31 December. Malicious npm releases that nobody has named yet reached the validator's sample at about 1.4 distinct a day until 17 December, and a validator on one laptop was up 29.6% of the time from 13 to 31 December. Until the gate opens, synthetic challenges are paid at most 30% of miner emission (that cap is being paid now) and the rest is burned by design ([MECHANISM.md](MECHANISM.md#what-the-burn-costs)).
- On real releases the reference miner has not yet done better than the best constant guess: its skill in the two real-world rounds closed so far (provisional, 3 malicious releases each) was −5.28 and −0.20.

These are written down in [MECHANISM.md](MECHANISM.md) and [AUDIT.md](AUDIT.md) rather than left for the judges to find.
