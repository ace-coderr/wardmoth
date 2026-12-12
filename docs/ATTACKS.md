# Attacks

Five cheating miners run against the honest one on live npm releases, labelled by real OSV advisories and npm takedowns. This page separates what has been **measured** from what has only been **constructed** to exercise the code.

## Measured: not yet

No scoring round has closed, so there are no skill scores or emission shares to report. A round needs at least 3 malicious releases, and in the first two days of the localnet experiment no advisory had matched any of about 2,700 challenged releases. The three releases labelled malicious in that time were labelling mistakes, found and fixed (see [AUDIT.md](AUDIT.md)): two were npm's own holding packages and one a takedown older than the release. None had a challenge that could count.

The localnet experiment stopped on 12 December, when the machine it ran on was shut down, without closing a round. The same six miners now move to testnet (netuid 705), and the measurement will come from there.

When rounds close, `scripts/export_attack_run.py` writes the scores, weights and raw logs to `docs/attack-run/` and this section is filled from them, whether or not the honest miner comes out ahead.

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
