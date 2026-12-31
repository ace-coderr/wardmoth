# Wardmoth: judge's guide

About five minutes. Dashboard: **https://ace-coderr.github.io/wardmoth/** ([Start here](https://ace-coderr.github.io/wardmoth/start.html)).

**Without our laptop:** `docker compose up` audits a recorded run and serves the dashboard and API on it at `localhost:8000`; `docker compose -f docker-compose.chain.yml up` starts a throwaway local chain with the validator and six miners. Prerequisites, commands, what you should see and common errors: [TRY_IT.md](TRY_IT.md).

## What it is

Wardmoth is a Bittensor subnet where miners race to say how likely a fresh npm release is to be malicious. The validator challenges every miner the moment a release appears and writes each signed answer into a hash-chained ledger that it anchors on chain. Truth arrives later from third parties (OSV advisories, npm security takedowns) and is scored at 12 hours and again at 7 days, with a strictly proper rule that pays calibrated, early and original answers. Because real malware is rare, a second source of clearly labelled **synthetic challenges** with sealed labels closes rounds about hourly. On top sit a dashboard, an HTTP API and an MCP server that a coding agent can ask before installing.

**Where testnet 705 stands (31 December 2026, 09:56 UTC).** The validator has been up **29.6%** of the time since 13 December. The real-world gate is closed: **4 of the 20** malicious releases it needs in 14 days. **2 real-world rounds** have closed (24 and 29 December, both still provisional) and 76 synthetic ones, with about **317,000 miner answers in closed rounds** (350,000 logged). Synthetic pay is at its **30% cap** and 70% is burned. The Network and Miner Board pages show the current figures.

## What is live, and what is a snapshot

The subnet runs on one laptop with no server, so the public site is a copy of real data published hourly. The banner at the top of every page says which you are looking at and how old it is.

| What | Live or snapshot | Where | Last live |
| --- | --- | --- | --- |
| Testnet subnet 705: neurons, weights, incentive | live, always (it is the chain) | steps below | the latest block |
| Validator, six miners, API, MCP | live while the laptop is on; not reachable from outside | `127.0.0.1` on the laptop | the banner |
| Dashboard | snapshot, hourly | https://ace-coderr.github.io/wardmoth/ | the banner, or [`meta.json`](https://ace-coderr.github.io/wardmoth/data/snapshot/meta.json) |
| Ledger | snapshot of the newest entries plus the entry last anchored | [Ledger page](https://ace-coderr.github.io/wardmoth/ledger.html) | same |
| Attack results | exported run, stamped with its time | [ATTACKS.md](ATTACKS.md), [Attack Lab](https://ace-coderr.github.io/wardmoth/attacks.html) | the export time on the page |

## Verify it on chain (testnet netuid 705)

uid 0 is the subnet owner, uid 1 the validator, uids 2 to 7 the miners: honest, spammer, lazy, copier (`leech`), late, twin.

**In the browser, no account:**

1. Open [polkadot.js on the Bittensor test chain](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/chainstate) and wait for the block number to appear (top left).
2. In *selected state query* choose `subtensorModule`.
3. Run each query with the **+** button:
   - `subnetworkN` with `705`: number of neurons (8);
   - `weights` with `705` and `1`: the validator's weights as `(uid, weight)` pairs, out of 65535;
   - `incentive` with `705`: each uid's share of miner emission.

**Or with the Bittensor CLI:**

```bash
btcli -n test subnets metagraph 705
```

No miner has passed the real-world gate yet, so the real-world part (at least 70% of the weight) goes to uid 0, whose miner share the chain burns or recycles rather than paying. The synthetic part is paid to miners with three scored rounds and a positive average. The rule changed twice on 14 December: weight sets before the first change show the honest miner with everything. The testnet endpoint sometimes misses the connection handshake; retry.

## The real-world gate may not have opened yet

**Expect it to be closed when you look.** On 31 December it had 4 of the 20. No miner can pass until the validator has asked about 20 distinct malicious releases from the last 14 days, and the measured rate does not reach that. From public advisory data, first releases of malicious packages came at 6 a day until 2 December and at about 1.4 a day since; a validator that never stopped and takes every first release and 5% of updates would hold about 20 distinct ones per 14 days, this one (up 29.6% of the time) well under half that. A wave like November's would open it in 7 to 9 days at 90% uptime; the quiet will not. Since 17 December the validator also takes updates from young, unscoped packages and looks at the first releases published while it was stopped ([MECHANISM.md](MECHANISM.md#what-the-burn-costs)): about 17 per 14 days at the laptop's uptime, 22 at 60% and 29 at 90%. The projection made on 16 December said that with a server that stays up the gate could open around 28 December to 1 January, **after Checkpoint #2**, and that at this uptime it would not; it has not. K is not lowered. The [Network](https://ace-coderr.github.io/wardmoth/network.html) and Miner Board pages show "waiting for positives: n of 20" and this projection while it is closed. Until then, everything the subnet pays comes from synthetic challenges and 70% is burned. What can be checked now: the gate's code, its tests (`tests/test_gate.py`), and each daily evaluation in the ledger.

## Why most emission is burned

**It is intentional.** Without real-world ground truth, performance on synthetic challenges is not paid beyond the proven 30%: the validator writes those challenges, and our own attacker shows they can be gamed ([ATTACKS.md](ATTACKS.md#found-a-leak-built-the-attacker)). The subnet gives up emission efficiency for robustness.

**What would unlock the other 70%.** A miner has to [pass the real-world gate](MECHANISM.md#the-real-world-gate): rank malicious releases above benign ones, better than chance, over at least 20 malicious releases it was asked about in the last 14 days. Then its proper score says how much of the part it gets, all of it only at a real-world average of zero or above. The reference miner's expected score is slightly above zero since [its prior was corrected](DETECTOR.md#calibration-to-the-live-rate); that is an estimate from held-out data, and the scored rounds so far do not bear it out: the reference miner's skill in the two real-world rounds closed so far (provisional, 3 malicious releases each) was −5.28 and −0.20, both below zero. Details, the burn by score, and one alternative with its proof obligations (not implemented): [MECHANISM.md](MECHANISM.md#what-the-burn-costs).

**Try to break it.** `tests/test_gate.py` runs the gate against constant, random, metadata, copying and campaign strategies. What it does not stop is listed in [ATTACKS.md](ATTACKS.md#against-the-real-world-gate).

## Verify the prediction ledger

- **In the browser:** open the [Ledger page](https://ace-coderr.github.io/wardmoth/ledger.html) and press *Verify chain in browser*. It recomputes the hashes itself.
- **One command** (also checks every miner signature and the validator's commitment on chain):

```bash
python -m scripts.verify_ledger
```

It ends with `ledger verified`, after lines giving the number of entries and signatures checked and the anchored entry it matched.

## Where each criterion is answered

| Criterion | Evidence |
| --- | --- |
| Incentive mechanism robustness (30%) | [MECHANISM.md](MECHANISM.md) sections 2 to 9; [ATTACKS.md](ATTACKS.md) (measured, including where it fails); [AUDIT.md](AUDIT.md) (what still works, marked open); tests `test_gate.py`, `test_weight_guarantee.py`, `test_scoring.py`, `test_settlement.py`, `test_families.py`, `test_synthetic.py`, `test_ledger_seal.py` |
| Technical execution, mechanism matches prototype (25%) | the formulas in MECHANISM.md are `subnet/scoring/`; rounds are recomputed from the ledger by `python -m scripts.audit_rounds`; netuid 705 runs the same code; [V11_NOTES.md](V11_NOTES.md) |
| Market relevance | [PITCH.md](PITCH.md): the gap between publish and advisory, buyers, incident context; the API and MCP server that answer a check today |
| Why Bittensor | a race with a delayed, third-party-verifiable answer; many detectors that fail differently; originality pays for diversity; `SetWeights` with commit-reveal stops weight copying |
| Sustainability beyond emissions | [PITCH.md](PITCH.md): paid API limits, watchlists, mirror gating; labels cost nothing to obtain |
| Scalability | one small machine runs validator, API and six miners; more miners need no validator changes; one validator is a stated limit ([AUDIT.md](AUDIT.md)) |
| Go-to-market | [PITCH.md](PITCH.md): free API and MCP, then CI and pre-install gates, then paid tiers |

## Three-minute walkthrough

1. **[Attack Lab](https://ace-coderr.github.io/wardmoth/attacks.html):** what each cheating miner earned. Look at real-world and synthetic columns separately.
2. **[Miner Board](https://ace-coderr.github.io/wardmoth/miners.html):** per-miner skill, false alarms, misses and calibration.
3. **[Live Feed](https://ace-coderr.github.io/wardmoth/live.html):** items marked *synthetic challenge* are validator-made tests; everything else is a real registry release.
4. **[Ledger](https://ace-coderr.github.io/wardmoth/ledger.html):** press *Verify*; find a `commit` entry, its `challenge`, the answers and the `reveal`, in that order.
5. **[Network](https://ace-coderr.github.io/wardmoth/network.html):** netuid, neurons, weights submitted, anchors.

## Reproduce it locally

With Docker (any OS, Intel or Apple silicon): [TRY_IT.md](TRY_IT.md). Without it, Linux, macOS or WSL 2:

```bash
git clone https://github.com/ace-coderr/wardmoth.git && cd wardmoth
bash scripts/localnet_up.sh
```

This starts a local Bittensor chain, creates throwaway wallets, registers a subnet, a validator and five miners, and stakes the validator. It took 3 minutes 12 seconds on a laptop with the chain image already downloaded. It ends like this (hotkeys and stake figures differ):

```
[bootstrap] subnet registered: netuid 2
[bootstrap] start_call ok: emissions active
[bootstrap] registered wm-validator on netuid 2
...
[bootstrap] staked τ100 on validator
[bootstrap] netuid 2 has 7 neurons:
[bootstrap]   uid  1 wm-validator  5EnZ... stake 63.3β permit=True
[bootstrap]   uid  2 wm-miner-1    5CUR... stake 0.0β permit=False
[bootstrap] state written to ~/.wardmoth/localnet-state.json
```

`shielded inner call expired, retry` lines on the fast chain are normal. Then run the subnet itself, with synthetic challenges at 360 an hour:

```bash
bash scripts/attack_experiment.sh start
curl -s http://127.0.0.1:8000/v1/rounds          # empty until the first round closes: 17 minutes after start in the measured run
python -m scripts.audit_rounds --data-dir ~/.wardmoth/experiment/validator
```

## Honest limits

- **npm is scored; PyPI is only monitored.** No PyPI detection result is claimed.
- **Empty releases are not scored.** Placeholders and name reservations with nothing to run are listed in the ledger as `excluded` and take no part in real-world rounds ([MECHANISM.md](MECHANISM.md#releases-with-nothing-to-run-are-not-scored)).
- **Provisional is not final.** 12-hour labels miss late advisories; day-7 settlement corrects the averages, but weights already paid stay paid.
- **Synthetic is not real-world.** It measures telling injected behaviour from harmless edits. Until a miner passes the gate, everything that is paid is paid for it (30% of miner emission at most; the rest is burned), and the validator that writes the challenges knows the answers.
- **The weight guarantee is narrow.** Hotkeys that have not passed the gate get at most 30% together; the chance that any of up to 256 no-skill hotkeys passes in 14 days is at most 0.05 ([MECHANISM.md](MECHANISM.md#the-guarantee)). A pass is evidence of ranking, not proof of code analysis, and a campaign spread over unrelated accounts weakens the bound.
- **The detector is a baseline.** Testnet rounds 1 to 3 ran detector v1; synthetic challenges are read by v2 from round 4, which is mixed. Held-out numbers, including where v2 is worse, are in [DETECTOR.md](DETECTOR.md); the rounds are in [ATTACKS.md](ATTACKS.md).
- **It is a laptop.** When it sleeps, nothing runs, and it has: see the uptime log below. The dashboard then shows the last snapshot and its age.
- **Everything on netuid 705 is ours:** one validator and six miners on one laptop. No outside miner has joined, and the miners' axon addresses are private ones, reachable only from that machine.

## Uptime log

The testnet deployment (netuid 705) has no server. Every stretch of more than two minutes without a ledger entry is listed on the Network page, which reads them from the ledger itself (`/v1/uptime`); the first three are below. From the ledger's start, 2026-12-13 09:13, to 31 December the validator was up 29.6% of the time, mostly because the laptop was asleep. Times are UTC.

| Down from | Back at | For | Cause |
|---|---|---|---|
| 12-13 10:16 | 12-13 10:19 | 4 min | Reboot. Services came back by themselves; unfinished challenges were voided. |
| 12-13 12:16 | 12-13 15:16 | 3 h 00 min | The laptop went to sleep. |
| 12-13 15:16 | 12-13 22:07 | 6 h 51 min | The same sleep, after a wake of 17 seconds. |

After the long sleep the validator sent every overdue re-check at once and the miners answered none of them: about 1500 misses per miner are in the ledger and in the failure counts, and stay there. It now drops registry re-checks that are more than 30 minutes late and works off the rest slowly.
