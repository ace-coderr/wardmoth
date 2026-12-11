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

### 3. What to ask the organisers for

| Line | τ |
| --- | --- |
| Subnet creation | 1.00 |
| 6 neuron registrations at `--max-burn 0.1` | 0.60 |
| Validator stake | 2.00 |
| Subtotal | 3.60 |
| +20% buffer (fees, retries, price drift) | 0.72 |
| **Needed with the spaced plan** | **4.32 → ask for 4.5** |

The 15.06 figure in docs/V11_NOTES.md is the worst case with back-to-back registrations and no stake. It is still a safe request: any TAO beyond ~4.5 stays in the owner wallet unused.

## Runbook

1. Wait for the TAO and check it: `btcli wallet balance --wallet.name wardmoth-owner --network test`.
2. Create the subnet right away (the 720-block creation rate limit may apply, see V11_NOTES.md), then register in order:
   ```bash
   python scripts/provision_subnet.py --network test --owner wardmoth-owner --miners 5 --max-burn 0.1 --stake 2
   ```
   Expect about 6 hours; leave it running, or re-run it, since it is idempotent.
3. Record the NetUID in README.md.
4. Start the always-on services on the VPS (see docs/DEPLOY.md): validator, API, miners, MCP server.
5. Confirm weights land: after an epoch, `GET /v1/miners` shows incentive for the honest miner.

## Hosting (not bought)

Plan from the earlier message: Hetzner CX23 (2 vCPU, 4 GB), CPX22 as fallback, ordered around Dec 18. Dec 14 to Jan 17 is 840 hours. Quoted at about €8 for CX23 and about €23 for CPX22, excluding VAT, from the pages read on 2026-12-11; I have not confirmed an IPv4 charge. **Nothing is ordered.**
