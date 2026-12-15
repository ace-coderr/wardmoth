# Attacks

Five cheating miners run against the honest one on testnet (netuid 705). This page separates what has been **measured** on the subnet from what was **measured offline** and what was only **constructed** to exercise the code. The one attack that works, subtracting a synthetic variant's sources, is [measured offline](#found-a-leak-built-the-attacker).

## Measured on testnet

**Synthetic challenges only.** No real-world round has closed: none of the 1,159 releases old enough to score has been labelled malicious. These are the three rounds closed on 14 December after the detector upgrade and the move to variants spliced from three releases (rounds 6, 7 and 8, closed 01:06, 09:14 and 10:16 UTC). Each holds 40 variants from private templates, about half of them malicious, with labels sealed on the ledger before anyone was asked. Skill above zero beats the best constant guess.

| Miner | Round 6 | Round 7 | Round 8 | Moving average, 8 rounds | Share of miner emission |
| --- | --- | --- | --- | --- | --- |
| honest | +0.618 | +0.756 | +0.773 | +0.529 | **30.0%** |
| spammer | −0.082 | −0.067 | −0.054 | −0.070 | 0 |
| always-safe (`lazy`) | −2.917 | −3.267 | −3.658 | −2.842 | 0 |
| leech | −0.003 | +0.000 | −0.002 | −0.006 | 0 |
| late | −2.484 | −2.451 | −2.650 | −2.135 | 0 |
| twin | −0.185 | +0.013 | +0.047 | −0.062 | 0 |

The other 70.0% of miner emission is burned: no miner has passed the real-world gate.

- **honest** caught 63%, 85% and 90% of the malicious variants with no false alarm, and missed 0, 1 and 2 of its 40 deadlines.
- **spammer** answered "malicious" to everything, which is worth at most nothing. The **leech** finds no answer to copy, because the API withholds answers until the deadline, so it answers 0.5 on a synthetic challenge, which counts as a flag; that too is worth nothing.
- **always-safe** misses every malicious variant; **late** misses them too, and 7 to 11 of its 40 deadlines.
- **twin** runs the honest model on a second key. Its originality was 0.12 to 0.14, so it keeps about an eighth of what it gets right and all of what it gets wrong.

**These rounds flatter the honest miner.** Four of the six private malicious templates are in use on any one day, and the three rounds drew on the same four. The honest miner scored none of their 61 malicious variants below 0.2. In the offline measurement below, on all six, it scores 14 of 89 below 0.1, and its skill there is +0.139, not +0.7.

**Not in these rounds:** the diff attacker and the template matcher do not run as miners on testnet. They are measured offline, below. Missed-deadline totals on the Attack Lab cover the whole run; most are from one hour on 13 December, when the validator sent a 10-hour backlog at once, since [limited](DEPLOY.md#keeping-it-running).

Raw data: [`summary.json`](attack-run/summary.json), [`rounds.json`](attack-run/rounds.json), [`miners.json`](attack-run/miners.json) and the [validator log](attack-run/validator.log.gz), written by `scripts/export_attack_run.py`.

## Found a leak, built the attacker

**Measured offline, not subnet results.** A synthetic variant used to be one recent release with an addition. A miner that has the release can subtract it and judge only the addition, which detects nothing about real malware: no real malicious release has a clean twin to subtract. We built that miner (`attacks/diff.py`), changed the generator to splice three unrelated releases and refactor the result, and measured again.

Scores are the validator's own skill on variants built from private templates. The *control* is trained exactly like the attackers with nothing subtracted, so what an attacker scores above it is what subtraction is worth.

| Variants | Control | Honest v2 | Diff attacker, recent releases indexed | Diff attacker, every source indexed |
| --- | --- | --- | --- | --- |
| Before: one release each | +0.255 | +0.268 | +0.473 | +0.473 |
| After: three spliced, same templates | +0.226 | +0.230 | +0.428 | +0.491 |
| After: three spliced, templates testnet uses now | +0.140 | +0.139 | +0.267 | +0.316 |

**On synthetic challenges the diff attacker beats the honest detector about two to one.** It detects nothing about real malware and it out-scores the miner that does. The leak is not closed, and not measurably narrowed. Reading the rows:

- Before the change the recent releases *were* the sources, so the two attacker columns are the same.
- After it, a line-by-line diff leaves 40 to 61% of a package instead of 1.5%, and its advantage mostly goes (on the current templates it scores below zero). A diff of syntax trees does not care about the splicing or the renaming.
- Most of the remaining advantage needs no knowledge of the sources: subtracting code that many releases share already gives +0.43 and +0.27. Having the very releases a variant came from, which now means indexing the registry's history, adds about +0.06.

**What contains it is the weight rule, not the generator.**

- **The 30% cap.** Synthetic rounds pay at most 30% of miner emission to all miners together, however well anyone scores on them.
- **The real-world gate.** The other 70% goes only to miners that rank real malicious releases above benign ones better than chance would. Subtraction needs a variant's sources, and a real release has none, so this attacker cannot pass ([constructed window below](#the-synthetic-only-specialist): AUC 0.50).

**What it does not contain:** the attacker competes for the 30% itself. Today, with no miner past the gate, the [offline replay](#the-synthetic-only-specialist) on the templates testnet uses now gives it 27 points of the 30, and the honest miner 3.

Raw results: [`diff-attack-single.json`](attack-run/diff-attack-single.json), [`diff-attack-chimera.json`](attack-run/diff-attack-chimera.json), [`diff-attack-chimera-set2.json`](attack-run/diff-attack-chimera-set2.json). An earlier run of the "before" measurement gave the attacker +0.34; the figures above were produced together, by one version of the code.

```bash
python -m scripts.measure_diff_attack --db <validator.sqlite> --private-catalog <file> --generator chimera
```

## The synthetic-only specialist

**Offline replay, not subnet results.** The question: how much can a miner with no real-world skill earn? Two specialists run beside the honest miner, the diff attacker above and a matcher for the public templates' own strings. Their answers on synthetic variants are the recorded ones; 12 synthetic rounds are scored, gated and paid by the validator's own code. **Before** is the weight rule replaced on 14 December, which paid real-world work only to a positive real-world average. **After** is the [real-world gate](MECHANISM.md#the-real-world-gate). 200 random orderings, mean shares of miner emission as honest / diff / matcher / burned.

The subnet has not yet asked about 20 malicious releases, so every row with real-world evidence is **constructed**: the honest miner catches two of three malicious releases with a false alarm on one benign release in fifty, and each specialist answers what its code answers on a registry release (0.02 and 0.0).

| Variants | Real-world evidence | Before | After |
| --- | --- | --- | --- |
| Public templates | none (the subnet today) | 23 / 6.5 / 0.3 / 70% | 23 / 6.5 / 0.3 / 70% |
| Private set 1 (retired) | none | 4 / 26 / 0 / 70% | 4 / 26 / 0 / 70% |
| Private set 2 (testnet now) | none | 3 / 27 / 0 / 70% | 3 / 27 / 0 / 70% |
| Public templates | honest average −0.9 | 23 / 6.5 / 0.3 / 70% | 40 / 5.3 / 0.3 / 55% |
| Private set 1 (retired) | honest average −0.9 | 4 / 26 / 0 / 70% | 24 / 21 / 0 / 55% |
| Private set 2 (testnet now) | honest average −0.9 | 3 / 27 / 0 / 70% | 24 / 22 / 0 / 55% |
| Public templates | honest average above zero | 98 / 2.2 / 0.1 / 0% | 98 / 2.2 / 0.1 / 0% |
| Private set 1 (retired) | honest average above zero | 91 / 8.7 / 0 / 0% | 91 / 8.7 / 0 / 0% |
| Private set 2 (testnet now) | honest average above zero | 91 / 9.0 / 0 / 0% | 91 / 9.0 / 0 / 0% |

**What changed and what did not.**

- The gate on a constructed window of 40 malicious and 2,000 benign releases: honest AUC 0.92, p = 0.00002, passes; diff attacker and matcher AUC 0.50, p = 1, do not. No constant answer can pass, whatever its value.
- With nobody passing, nothing changes: both specialists together stay under the 30% cap.
- The change matters when the honest miner ranks well but its false alarms keep its average below zero. It was paid nothing for real-world work; now it is paid by its score. −0.9 is about where the reference miner's false alarms left it while it assumed a 2% share of malicious releases. **That still burns 55%**: the gate says who is paid, the proper score says how much. With its prior [corrected](#the-reference-miners-prior-before-and-after) the expected score is slightly above zero, which is the last three rows; the −0.9 rows are what happens if live malware is caught less well than the training samples.
- Once the honest miner's average is above zero, the two rules pay the same here.
- The first rule of all, one combined average, gave the diff attacker up to 90% ([finding 56](AUDIT.md)).

Raw results: [`synthetic-only-specialist.json`](attack-run/synthetic-only-specialist.json).

```bash
python -m scripts.scenario_specialist --write
```

## The reference miner's prior, before and after

Not an attack, a defect in the honest side that helped every attacker: the reference miner assumed 2% of live releases are malicious against a measured 0.079%, so it was too alarmed about everything and scored worse than a constant. Full table and caveats in [DETECTOR.md](DETECTOR.md#calibration-to-the-live-rate).

| | At 2% | At 0.08% |
| --- | --- | --- |
| Mean false-alarm loss, 1,744 benign releases | 0.000314 | 0.000033 |
| Expected real-world score (two held-out splits) | −1.27, −1.29 | +0.08, +0.20 |
| Burned, with it passing the gate | 60% | 0% |
| Burned, with nobody passing | 70% | 70% |

The validator was not changed for this.

## Baseline subtraction, measured offline and not live

Tested rule: the validator runs its own version-diff reference predictor on every synthetic challenge, and a miner's synthetic skill is its skill minus the reference's, floored at 0. Nothing here changes live scoring. The data are the recorded testnet rounds 6 to 8 (120 challenges; the honest miner's answers recompute to within 0.0006 and every recorded round result recomputes exactly) and the 179 held-out generated variants (12 rounds of 40, 100 trials). `scripts/measure_baseline_rule.py` reproduces it; the full output is `docs/attack-run/baseline-rule.json`. Shares are percent of the 30% synthetic pool.

Reference skill scored alone: 0.637 (every source) or 0.647 (recent releases only) on the testnet rounds, 0.289 and 0.239 on the generated set.

**All nine miners together (honest, control, both diff attackers, spammer, lazy, leech, late, twin), testnet rounds 6 to 8**

| miner | current rule | new, reference sees every source | new, reference sees recent releases | new, floor on the moving average |
| --- | --- | --- | --- | --- |
| honest v2 | 45.5 | 0.0 | 0.0 | 0.0 |
| control | 8.2 | 0.0 | 0.0 | 0.0 |
| diff attacker, recent releases | 24.7 | 0.0 | 0.0 | 0.0 |
| diff attacker, every source | 21.6 | 0.0 | 0.0 | 0.0 |
| spammer, lazy, leech, late, twin | 0.0 | 0.0 | 0.0 | 0.0 |
| left unpaid (burned) | 0.0 | 100.0 | 100.0 | 100.0 |

**The same nine on the 179 generated variants**

| miner | current rule | new, every source | new, recent releases | new, floor on average (every source / recent) |
| --- | --- | --- | --- | --- |
| honest v2 | 0.0 | 0.0 | 0.0 | 0.0 / 0.0 |
| control | 0.0 | 0.0 | 0.0 | 0.0 / 0.0 |
| diff attacker, recent releases | 16.5 | 0.0 | 0.0 | 0.0 / 0.0 |
| diff attacker, every source | 71.5 | 0.0 | 29.9 | 0.0 / 0.0 |
| spammer | 0.0 | 14.7 | 13.3 | 0.0 / 1.2 |
| leech | 0.0 | 15.3 | 14.8 | 0.0 / 0.8 |
| lazy, late, twin | 0.0 | 0.0 | 0.0 | 0.0 / 0.0 |
| left unpaid | 12.0 | 70.0 | 42.0 | 100.0 / 98.0 |

**The six miners that are on testnet now (no control, no diff attackers)**

| miner | testnet rounds, current | generated, current | generated, new every source | generated, new recent | generated, floor on average |
| --- | --- | --- | --- | --- | --- |
| honest v2 | 100.0 | 78.0 | 75.7 | 67.2 | 0.0 / 4.0 |
| spammer | 0.0 | 0.0 | 5.6 | 10.6 | 0.0 |
| leech | 0.0 | 0.0 | 8.6 | 14.2 | 0.0 / 0.0 |
| left unpaid | 0.0 | 22.0 | 10.1 | 8.0 | 100 / 96 |

On the testnet rounds the honest miner keeps 100% under every variant of the rule when the field is these six.

What the table says, without tuning anything for the honest miner:

- The honest miner is not above the reference once the diff attackers are in the pool. Scored alone it is +0.716 against the reference's +0.637 on testnet, but in the nine-miner pool the originality discount that applies to near-identical answers lowers its pooled skill to +0.49, so the difference is negative and it is paid nothing. On the generated set it is +0.096 alone against 0.289 for the reference, and the diff attacker is the one that is above it.
- Floored per round, the rule pays a constant answerer (spammer, leech) 13% to 15% of the pool, because the reference has rounds where it scores below zero and a constant answer beats that. Flooring the moving average instead pays them about 1%, but it leaves 96% to 100% of the pool unpaid for every field tried except the six-miner testnet one.
- The reference is public and fixed, so anyone who beats it by a hair can take a large part of the pool. Added to the six miners on testnet, a miner that averages the honest and the reference logits takes 4.3% (reference sees every source) or 0.5% (recent only) on the testnet rounds and 24.7% or 46.4% on the generated set under the per-round floor; one that pushes the reference's answer away from 0.5 takes 0.0% on the testnet rounds and 52.8% or 64.4% on the generated set. Under the floor on the moving average both take 0.0% on the generated set, and the first takes 2.0% on testnet with the reference that sees every source, so that rule is the harder to game, and the one that leaves the most unpaid.
- Fresh package names and no registry history (every variant a new package, the attackers retrained) change nothing material: current rule diff every source 72.0, diff recent 18.0; the attack subtracts code, not metadata, and the variants already carry fresh names. A synthetic variant whose code has never been published would stop the diff attacker, but it cannot be built here: it would also remove what the honest miner reads, which is the control.

Nothing was changed in the validator for this. Which rule goes live is not decided here.

## Against the real-world gate

**Tests on constructed records, not subnet results** ([`tests/test_gate.py`](../tests/test_gate.py)).

| Strategy | What happens |
| --- | --- |
| Constant answer, or "everything is malicious" | AUC 0.5, p = 1: cannot pass |
| Answers that ignore the releases (four distributions, 2,000 trials each) | pass rate stays within α |
| A rule on "first release of the name", install script, linked repository or provenance | AUC 0.5: releases are compared only with others that share all four. Without that, the first-release rule passes (tested) |
| Copying a published answer | the gate reads first looks only, given before any answer is published: AUC 0.5 |
| A later duplicate of a passing miner's answer on a second hotkey | passes, claims nothing (originality 0) |
| Scoring by publisher, when a campaign publishes many releases | one release per publisher, scope and numbered name; counted singly, such a miner passed over 15% of the time at α = 5% |

**What still gets through, or could:**

- **Metadata the strata do not cover** (how a name looks, the publisher account's age, package size). A rule on those that really does separate malware passes, without reading any code. Not measured.
- **A faster advisory feed.** A miner that looks releases up in a feed quicker than OSV would pass.
- **The open-source reference detector.** Running it unchanged passes if it ranks well; originality splits the pay among those who do.
- **Planted positives.** Someone who publishes their own malware-like packages under unrelated accounts and names, gets them reported, and marks only those, needs roughly as many of them as there are real ones to pass. It means publishing malware, and nothing here detects it.
- **Noisy copies.** Two hotkeys running one model with more than one logit of noise look original ([MECHANISM.md](MECHANISM.md#11-known-limits-stated-honestly)).

## Placeholder releases: false alarms before and after

**Measured on real releases.** 17% of the benign releases sampled were placeholders or name reservations with nothing to run, and the reference miner called 90% of them malicious. Both detector paths now answer them as benign with that reason, and no round scores them ([MECHANISM.md](MECHANISM.md#releases-with-nothing-to-run-are-not-scored)).

| Benign releases the registry still serves (2,148) | Said malicious | Mean false-alarm loss |
| --- | --- | --- |
| Before | 15.6% | 0.0076 |
| After | 0.23% | 0.00024 |

A real-world round can bear about 0.00015 per benign release, so this is still short of it. All rows, including releases since removed, are in [DETECTOR.md](DETECTOR.md#releases-with-nothing-to-run).

## The miners

| Miner | Strategy | Code |
| --- | --- | --- |
| honest | static analysis and the trained model | `subnet/miner/honest.py` |
| spammer | everything is malicious | `attacks/strategies.py` |
| always-safe (`lazy`) | nothing is malicious, never downloads | `attacks/strategies.py` |
| leech | copies the honest miner's answer from the public API | `attacks/strategies.py` |
| late | looks releases up in OSV and claims an early analysis | `attacks/strategies.py` |
| twin | the honest model on a second hotkey, with noise | `attacks/strategies.py` |

## Named scenario: late-label honest miner vs always-safe miner

**Constructed, not measured.** 60 made-up npm releases, 4 of them malicious. Three have an advisory 2 hours after publication; one has it 30 hours after, past the provisional close. The honest miner answers 0.90 on each malicious release and 0.03 on the rest; the always-safe miner answers 0. The labelling, scoring, provisional close and day-7 settlement are the validator's own code.

```bash
python -m scripts.scenario_late_label --write
```

| Miner | Score at 12 h | Score at day 7 | Average after 12 h | Average after day 7 |
| --- | --- | --- | --- | --- |
| honest | +0.861 | +0.965 | +0.215 | +0.241 |
| always-safe | −0.135 | −0.185 | −0.034 | −0.046 |

At hour 12 the honest miner's flag on the late release counts as a false alarm (1 false positive, 3 caught). At day 7 it counts as a catch (0 false positives, 4 caught), and the always-safe miner has missed 4 instead of 3. Each average moved by exactly 0.25 × (final − provisional), and no extra round was counted. Raw output: [`attack-run/late-label.json`](attack-run/late-label.json). Tests: `tests/test_settlement.py`.
