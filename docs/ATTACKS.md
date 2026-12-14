# Attacks

Five cheating miners run against the honest one on live npm releases, labelled by real OSV advisories and npm takedowns. This page separates what has been **measured** from what has only been **constructed** to exercise the code.

## Measured: not yet

No scoring round has closed, so there are no skill scores or emission shares to report. A round needs at least 3 malicious releases, and in the first two days of the localnet experiment no advisory had matched any of about 2,700 challenged releases. The three releases labelled malicious in that time were labelling mistakes, found and fixed (see [AUDIT.md](AUDIT.md)): two were npm's own holding packages and one a takedown older than the release. None had a challenge that could count.

The localnet experiment stopped on 12 December, when the machine it ran on was shut down, without closing a round. The same six miners now move to testnet (netuid 705), and the measurement will come from there.

When rounds close, `scripts/export_attack_run.py` writes the scores, weights and raw logs to `docs/attack-run/` and this section is filled from them, whether or not the honest miner comes out ahead.

## Found a leak, built the attacker

**Measured offline, not subnet results.** A synthetic variant used to be one recent release with an addition. A miner that has the release can subtract it and judge only the addition, which detects nothing about real malware: no real malicious release has a clean twin to subtract. We built that miner (`attacks/diff.py`), changed the generator to splice three unrelated releases and refactor the result, and measured again.

Scores are the validator's own skill on variants built from private templates. The *control* is trained exactly like the attackers with nothing subtracted, so what an attacker scores above it is what subtraction is worth.

| Variants | Control | Honest v2 | Diff attacker, recent releases indexed | Diff attacker, every source indexed |
| --- | --- | --- | --- | --- |
| Before: one release each | +0.255 | +0.268 | +0.473 | +0.473 |
| After: three spliced, same templates | +0.226 | +0.230 | +0.428 | +0.491 |
| After: three spliced, templates testnet uses now | +0.140 | +0.139 | +0.267 | +0.316 |

**Verdict: not closed, and not measurably narrowed.** The attacker still beats the honest detector about two to one. Reading the rows:

- Before the change the recent releases *were* the sources, so the two attacker columns are the same.
- After it, a line-by-line diff leaves 40 to 61% of a package instead of 1.5%, and its advantage mostly goes (on the current templates it scores below zero). A diff of syntax trees does not care about the splicing or the renaming.
- Most of the remaining advantage needs no knowledge of the sources: subtracting code that many releases share already gives +0.43 and +0.27. Having the very releases a variant came from, which now means indexing the registry's history, adds about +0.06.

What limits the damage is not the generator but the weight rule: synthetic rounds pay at most 30% of miner emission to everyone together. Raw results: [`diff-attack-single.json`](attack-run/diff-attack-single.json), [`diff-attack-chimera.json`](attack-run/diff-attack-chimera.json), [`diff-attack-chimera-set2.json`](attack-run/diff-attack-chimera-set2.json). An earlier run of the "before" measurement gave the attacker +0.34; the figures above were produced together, by one version of the code.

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
