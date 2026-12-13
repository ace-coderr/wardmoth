# Testnet plan (T9)

Status: **waiting for test TAO.** Nothing below has been run on testnet yet. The provisioning script was tested against the local chain and with `--dry-run` against testnet.

## Decisions

### 1. Registrations are spaced out, not back to back

The neuron burn price rises about 26% per registration and halves every 360 blocks (72 minutes at 12 s blocks). I measured both on the local chain on 2026-12-11:

| Measurement | Result | Prediction from the docs |
| --- | --- | --- |
| Price right after one registration, against the decayed price before it | ×1.24 (8 blocks of decay in between) | ×1.26 |
| Price after 279 further blocks | ×0.584 | 2^(−279/360) = ×0.584 |

So the price after paying `p` is `1.26p`, and it takes `log2(1.26)` of a half-life, about **24 minutes**, to fall back to `p`. A new subnet starts at τ1.0, which is also the price of the first registration if we do not wait.

Waiting for the price to reach a target `P` before each registration costs about `6P` for 1 validator and 5 miners:

| `--max-burn` | Neuron burns (6) | Total waiting |
| --- | --- | --- |
| none (back to back) | τ11.54 (worst case) | none |
| 0.7 | τ4.20 | 2.6 h |
| 0.4 | τ2.40 | 3.6 h |
| **0.1 (default plan)** | **τ0.60** | **6.0 h** |
| 0.05 | τ0.30 | 7.2 h |

`scripts/provision_subnet.py` does this automatically: before each registration it polls `sub.subnets.burn(netuid)` and waits until the price is at or below `--max-burn`, then funds that wallet from the owner coldkey with the exact price plus a margin, and registers. It is resumable, so a restart continues where it stopped.

### 2. The validator gets its own hotkey and 2 TAO of stake

I chose a separate validator hotkey and coldkey (`wardmoth-validator`), staked with τ2, rather than running the validator on the owner key. Reasons:

- **Key separation.** The validator runs always-on on a rented server. A validator on the owner hotkey would put the owner identity on that machine. With a separate wallet, only the validator's keys are there, and the owner coldkey stays offline.
- **It matches what judges will look for.** A subnet whose owner is also its only validator cannot show that the validator is a distinct role, and the audit in docs/AUDIT.md reasons about the owner UID as the burn destination.
- **It is cheap.** The stake is not spent: it is staked on the validator's own hotkey and can be unstaked after judging. The only sunk cost is the one extra registration, about τ0.1 at the planned price.
- **It works on testnet.** `StakeThreshold` is 0 on testnet, and with fewer than 64 neurons every neuron gets a validator permit after the next epoch (observed on the local chain).

The fallback, if the separate validator cannot get a permit, is to run it on the owner hotkey (UID 0 always holds a permit). It is one flag away: the validator only needs a wallet name.

### 3. The budget: 6 TAO requested

The request to the organisers is **τ6**. The build is planned inside it:

| Line | τ |
| --- | --- |
| Subnet creation | 1.00 |
| 6 neuron registrations (1 validator + 5 miners), spaced, at `--max-burn 0.1` | 0.60 |
| Validator stake (kept as stake, recoverable after judging) | 2.00 |
| **Planned use** | **3.60** |
| Retry margin (fees, failed or repeated registrations, price drift) | 2.40 |
| **Total** | **6.00** |

How the margin is used, in order: fees and retried registrations first. If the 6-hour spaced registration is too slow for the Dec 20 deadline, `--max-burn` can be raised to 0.2 (about τ1.2 of burns, about 4.8 hours of waiting), which still fits. The script will not go past 0.4 (about τ2.4, 3.6 hours) without a new decision. Whatever is not used stays in the owner wallet.

`scripts/provision_subnet.py` records every wallet's balance (plus the validator's stake) before it starts and prints a **spend report** at the end: held before, held now, total spent, and the neuron burns at their quoted prices. That report, not this plan, is what gets quoted to the organisers after T9. The 15.06 figure in docs/V11_NOTES.md remains the worst case with back-to-back registrations; the spaced plan makes it unnecessary.

## As run (2026-12-12)

The organisers sent **τ20** instead of the τ6 planned for above. The run uses:

- a hard ceiling of **τ12** spent or staked (`--max-total 12`, enforced by the script before every step), leaving at least τ8 for re-registrations and extra miners;
- **6 miners** (the honest one and five adversaries) and the validator, 7 registrations;
- **`--max-burn 1.2`**, so registrations take about 2 hours instead of 6. After a registration at the cap the price is τ1.51 and takes about 120 blocks (24 minutes) to fall back, whatever the cap, so a higher cap buys little time: τ1.25 would have saved about 4 minutes;
- τ2 of validator stake, as planned.

```bash
bash scripts/provision_testnet.sh     # resumes across the public endpoint's dropped connections
```

The sections above are the earlier plan, kept for the record.

Result (13 December): netuid **705**, validator and six miners registered, τ2 staked. Total out **τ7.5272** of the τ12 ceiling (τ1.0 subnet creation, about τ4.57 registrations, τ2.0 stake that is still ours); **τ12.4728** stays free across the test wallets, τ10.6568 of it on the owner coldkey. The last three registrations cost about τ0.004 each, because the price had decayed to the floor overnight while the laptop slept.

## Runbook

1. Wait for the TAO and check it: `btcli wallet balance --wallet.name wardmoth-owner --network test`.
2. Create the subnet right away (the 720-block creation rate limit may apply, see V11_NOTES.md), then register in order:
   ```bash
   bash scripts/provision_testnet.sh
   ```
   Expect about 2 hours; it is idempotent.
3. Record the NetUID in README.md, and note the spend report the script printed.
4. Start the validator, API and miners: `bash scripts/testnet.sh start`.
5. Confirm weights land: after an epoch, `GET /v1/miners` shows incentive for the honest miner.

## Hosting

No server is rented (decided 13 December: no budget). The subnet runs on one laptop, and the dashboard on GitHub Pages keeps the last exported snapshot. See [DEPLOY.md](DEPLOY.md).
