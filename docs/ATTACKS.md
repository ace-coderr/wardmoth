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

**Offline replay, not subnet results.** The question: how much can a miner with no real-world skill earn? Two specialists run beside the honest miner, the diff attacker above and a matcher for the public templates' own strings. Their answers on synthetic variants are the recorded ones; 12 synthetic rounds are scored and paid by the validator's own code, once with the rule in use until 14 December (one combined average) and once with the current one. 200 random orderings, mean shares of miner emission.

With no real-world round, which is the subnet today:

| Variants | Miner | Before the fix | After |
| --- | --- | --- | --- |
| Public templates | honest / diff / matcher / burned | 77 / 22 / 1 / 0% | 23 / 6.5 / 0.3 / 70% |
| Private set 1 (retired) | honest / diff / matcher / burned | 13 / 87 / 0 / 0% | 4 / 26 / 0 / 70% |
| Private set 2 (testnet now) | honest / diff / matcher / burned | 10 / 90 / 0 / 0% | 3 / 27 / 0 / 70% |

With four **constructed** real-world rounds (the honest miner catches two of three malicious releases with one false alarm; the specialists answer what their code answers on a registry release):

| Variants | Diff attacker before | after | Honest before | after |
| --- | --- | --- | --- | --- |
| Public templates | 2.7% | 2.2% | 97% | 98% |
| Private set 1 (retired) | 6.6% | 8.7% | 93% | 91% |
| Private set 2 | 0.9% | 9.0% | 99% | 91% |

**The fix is not better everywhere.** Once real evidence exists, the old blend let it swamp the synthetic average; the current rule keeps a separate synthetic part of 10%, and whoever leads on synthetic takes most of it. That is at most 10 points to a specialist, against up to 90 before.

**Where the guarantee stops: luck.** Hotkeys that each flag one random real release a round, with a good synthetic record besides:

| Hotkeys | Real rounds | Mean share together | 95th percentile | Worst of 300 runs |
| --- | --- | --- | --- | --- |
| 1 | 1 | 30% | 35% | 35% |
| 1 | 4 | 30% | 30% | 37% |
| 20 | 1 | 33% | 35% | 35% |
| 20 | 4 | 30% | 30% | 46% |

The 30% bound holds for anyone whose real-world average is not positive; a lucky positive one goes above it until it runs out. Raw results: [`synthetic-only-specialist.json`](attack-run/synthetic-only-specialist.json).

```bash
python -m scripts.scenario_specialist --write
```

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
