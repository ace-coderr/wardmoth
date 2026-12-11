# Wardmoth: the pitch

**One question, answered by a market: is this release malicious, and how sure are you?**

## The problem

Supply-chain malware lands as an ordinary release and is installed in the gap before anyone reports it. Measured on 2026-12-11: PyPI publishes about 50,000 events a day and npm about 400,000 registry changes a day, of which roughly 2% are the first release of a new name. Defenders have a few feeds and a few vendors. Attackers adapt to whatever those do.

Closer to home: the Bittensor ecosystem has been a target. OpenSSF advisories exist for `bitensor-cli` (a typosquat of `bittensor-cli`, MAL-2025-47748), `gztensor-cli` (key collection and a backdoor, MAL-2026-53), `btcli-security` (plaintext key capture, MAL-2026-162) and a family of "burn monitor" packages that exfiltrated the clipboard. All of them are in the 153-release replay set ([GROUNDTRUTH.md](GROUNDTRUTH.md)). A reported compromise of `bittensor-wallet` 4.0.2 could not be verified (no advisory, no artifact), so it is deliberately left out.

## Why a subnet

- **Verifiable answer, delayed.** The truth arrives later from third parties (OSV malicious-packages advisories, registry takedowns). No one can fake or edit it, which is the property an incentive mechanism needs.
- **Diversity pays.** Static analysis, behavioural heuristics, maintainer-graph models and LLM review all fail differently. A scoring rule that rewards being right *and different* makes the network better than any one of them.
- **Early beats right-eventually.** Re-check stages and stage weights pay for catching a release in its first minutes, which is the only time detection matters.

## The mechanism in four lines

Proper score, a miss costs four false alarms. Skill measured against the best constant guess, so spam and laziness score at or below zero. Originality across stages and hotkeys, so copies earn nothing and do not hurt their source. Moving average with a probation of three rounds, so a new key cannot snipe.

Measured, not argued: five cheating miners run against the honest one on live registries ([ATTACKS.md](ATTACKS.md)). Judges can break it in the Attack Lab, or run `scripts/attack_experiment.sh` themselves.

## What exists today

- Validator, miner, scoring, hash-chained ledger anchored on chain, signed prediction commitments (`btauth/1`).
- Live npm and PyPI feeds, OSV label pipeline, a sealed replay benchmark with a commit-reveal answer key.
- A static-analysis honest miner with a model trained on real labelled releases and published held-out metrics ([DETECTOR.md](DETECTOR.md)).
- Public API, MCP server (stdio and HTTP) with independent commitment verification, and a dashboard that recomputes the ledger hash chain in your browser.
- Testnet subnet, validator and miners kept live through judging ([DEPLOY.md](DEPLOY.md)).

## Market and go-to-market

**Buyers.** Engineering teams that install dependencies automatically, CI platforms, internal registries and mirrors, and AI coding agents that run `npm install` and `pip install` on their own. The last group is new and growing: an agent has no instinct for typosquats, and an MCP tool that answers in a second fits where it already works.

**Path.**
1. Free: the public API, the dashboard and the MCP server. Developers and agents adopt it because it costs nothing and explains itself.
2. Integrations: a GitHub Action and pre-install hook that fail a build above a chosen probability.
3. Paid, beyond emissions: higher rate limits and SLAs, private watchlists (alert me when any release matching my dependency graph scores above 0.5), an enterprise feed into SIEMs, and private mirrors that gate on the score. Revenue pays validators and miners in TAO through the subnet's normal mechanism, so the paid product and the incentive point the same way.

**Why it is sustainable without emissions.** The expensive part, labels, is free and third-party. The cost of running is a small VPS and registry bandwidth. Demand is recurring: every new release must be judged once and every dependency graph re-watched.

## Honest weaknesses

- Label lag means a round cannot close for days, and some malicious releases are never labelled.
- The shipped detector is small and trained on a modest number of real malicious releases; it is a strong baseline for miners to beat, not a finished product.
- On a young subnet with few miners, originality credit is thin by construction.

These are written down in [MECHANISM.md](MECHANISM.md) and [AUDIT.md](AUDIT.md) rather than left for the judges to find.
