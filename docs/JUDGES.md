# Wardmoth: judge's guide

About five minutes. Dashboard: **https://ace-coderr.github.io/wardmoth/** ([Start here](https://ace-coderr.github.io/wardmoth/start.html)).

## What it is

Wardmoth is a Bittensor subnet where miners race to say how likely a fresh npm release is to be malicious. The validator challenges every miner the moment a release appears and writes each signed answer into a hash-chained ledger that it anchors on chain. Truth arrives later from third parties (OSV advisories, npm security takedowns) and is scored at 12 hours and again at 7 days, with a strictly proper rule that pays calibrated, early and original answers. Because real malware is rare, a second source of clearly labelled **synthetic challenges** with sealed labels closes rounds about hourly. On top sit a dashboard, an HTTP API and an MCP server that a coding agent can ask before installing.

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

Synthetic challenges can pay at most 30% of miner emission, all miners together, and no real-world round has closed yet, so at least 70% of the weight goes to uid 0, whose miner share the chain burns or recycles rather than paying. Until a miner has three scored rounds and a positive average, all of it does. The rule changed on 14 December: weight sets before then show the honest miner with everything. The testnet endpoint sometimes misses the connection handshake; retry.

## Why most emission is burned

**It is intentional.** Without real-world ground truth, performance on synthetic challenges is not paid beyond the proven 30%: the validator writes those challenges, and our own attacker shows they can be gamed ([ATTACKS.md](ATTACKS.md#found-a-leak-built-the-attacker)). The subnet gives up emission efficiency for robustness.

**What would unlock the other 70%.** A miner with a positive real-world average over three rounds; 0.1 is enough for all of it. Measured on 14 December from public feeds, about 6 countable malicious releases a day reach the sample, so a real round could close about every half day. The data is not the main obstacle: a round holds about 3,900 releases, and our reference miner's false alarms on them cost about twice what a round can bear. Numbers, the steady-state table and one alternative rule with its proof obligations (not implemented): [MECHANISM.md](MECHANISM.md#what-the-burn-costs).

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
| Incentive mechanism robustness (30%) | [MECHANISM.md](MECHANISM.md) sections 2 to 9; [ATTACKS.md](ATTACKS.md) (measured, including where it fails); [AUDIT.md](AUDIT.md) (what still works, marked open); tests `test_weight_guarantee.py`, `test_scoring.py`, `test_settlement.py`, `test_families.py`, `test_synthetic.py`, `test_ledger_seal.py` |
| Technical execution, mechanism matches prototype (25%) | the formulas in MECHANISM.md are `subnet/scoring/`; rounds are recomputed from the ledger by `python -m scripts.audit_rounds`; netuid 705 runs the same code; [V11_NOTES.md](V11_NOTES.md) |
| Market relevance | [PITCH.md](PITCH.md): the gap between publish and advisory, buyers, incident context; the API and MCP server that answer a check today |
| Why Bittensor | a race with a delayed, third-party-verifiable answer; many detectors that fail differently; originality pays for diversity; `SetWeights` with commit-reveal stops weight copying |
| Sustainability beyond emissions | [PITCH.md](PITCH.md): paid API limits, watchlists, mirror gating; labels cost nothing to obtain |
| Scalability | one small machine runs validator, API and six miners; more miners need no validator changes; one validator is a stated limit ([AUDIT.md](AUDIT.md)) |
| Go-to-market | [PITCH.md](PITCH.md): free API and MCP, then CI and pre-install gates, then paid tiers |

## Three-minute walkthrough

1. **[Attack Lab](https://ace-coderr.github.io/wardmoth/attacks.html):** what each cheating miner earned. Look at real-world and synthetic columns separately.
2. **[Miner Board](https://ace-coderr.github.io/wardmoth/miners.html):** per-miner skill, false alarms, misses and calibration.
3. **[Live Feed](https://ace-coderr.github.io/wardmoth/index.html):** items marked *synthetic challenge* are validator-made tests; everything else is a real registry release.
4. **[Ledger](https://ace-coderr.github.io/wardmoth/ledger.html):** press *Verify*; find a `commit` entry, its `challenge`, the answers and the `reveal`, in that order.
5. **[Network](https://ace-coderr.github.io/wardmoth/network.html):** netuid, neurons, weights submitted, anchors.

## Reproduce it locally

Linux, macOS or WSL 2.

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
- **Synthetic is not real-world.** It measures telling injected behaviour from harmless edits. Until a real-world round closes, everything that is paid is paid for it (30% of miner emission at most; the rest is burned), and the validator that writes the challenges knows the answers.
- **The weight guarantee is narrow.** Without a positive real-world average, any set of hotkeys gets at most 30% together ([MECHANISM.md](MECHANISM.md#the-guarantee), `tests/test_weight_guarantee.py`). A positive real-world average can still be luck when a round has only 3 malicious releases.
- **The detector is a baseline.** Testnet rounds 1 to 3 ran detector v1; synthetic challenges are read by v2 from round 4, which is mixed. Held-out numbers, including where v2 is worse, are in [DETECTOR.md](DETECTOR.md); the rounds are in [ATTACKS.md](ATTACKS.md).
- **It is a laptop.** When it sleeps, nothing runs, and it has: see the uptime log below. The dashboard then shows the last snapshot and its age.
- **Everything on netuid 705 is ours:** one validator and six miners on one laptop. No outside miner has joined, and the miners' axon addresses are private ones, reachable only from that machine.

## Uptime log

The testnet deployment (netuid 705) has no server. Every stretch of more than two minutes without a ledger entry is listed here and on the Network page, which reads them from the ledger itself (`/v1/uptime`). Times are UTC; the ledger starts at 2026-12-13 09:13.

| Down from | Back at | For | Cause |
|---|---|---|---|
| 12-13 10:16 | 12-13 10:19 | 4 min | Reboot. Services came back by themselves; unfinished challenges were voided. |
| 12-13 12:16 | 12-13 15:16 | 3 h 00 min | The laptop went to sleep. |
| 12-13 15:16 | 12-13 22:07 | 6 h 51 min | The same sleep, after a wake of 17 seconds. |

After the long sleep the validator sent every overdue re-check at once and the miners answered none of them: about 1500 misses per miner are in the ledger and in the failure counts, and stay there. It now drops registry re-checks that are more than 30 minutes late and works off the rest slowly.
