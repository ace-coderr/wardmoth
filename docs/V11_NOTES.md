# Bittensor 11 notes

Everything here was checked on **2026-12-11** against the sources linked in each section, and where possible against the live testnet chain. Wardmoth targets **bittensor 11.3.11** (latest on PyPI that day; requires Python >=3.10,<3.15).

Primary sources:

- Migration guide: <https://www.bittensor.com/docs/migration> (source: [`docs/migration.mdx`](https://github.com/RaoFoundation/subtensor/blob/main/docs/migration.mdx))
- SDK README in the monorepo: [`RaoFoundation/subtensor/sdk/python/README.md`](https://github.com/RaoFoundation/subtensor/blob/main/sdk/python/README.md)
- Signed requests (btauth/1): <https://www.bittensor.com/docs/guides/signed-requests> ([source](https://github.com/RaoFoundation/subtensor/blob/main/docs/guides/signed-requests.mdx))
- Local development: <https://www.bittensor.com/docs/guides/local-development> ([source](https://github.com/RaoFoundation/subtensor/blob/main/docs/guides/local-development.mdx))
- Mining: <https://www.bittensor.com/docs/guides/mining>, Validating: <https://www.bittensor.com/docs/guides/validating>
- Registration burn: <https://www.bittensor.com/docs/guides/mining/burn>
- Generated tx references: [`register-subnet`](https://www.bittensor.com/docs/tx/register-subnet), [`start-call`](https://www.bittensor.com/docs/tx/start-call), [`serve-axon`](https://www.bittensor.com/docs/tx/serve-axon)
- Community guides: <https://guides.learnbittensor.org> ([`subnets/create-a-subnet`](https://github.com/latent-to/developer-docs/blob/main/docs/subnets/create-a-subnet.md), [`local-build/deploy`](https://github.com/latent-to/developer-docs/blob/main/docs/local-build/deploy.md))

## Things that contradict the brief or older docs

| # | What the brief or older docs say | What is true for v11 today | Source |
| --- | --- | --- | --- |
| 1 | "the monorepo README (github.com/opentensor/bittensor)" | `opentensor/bittensor` is **archived**. Its README says SDK development moved to the subtensor monorepo [`RaoFoundation/subtensor`](https://github.com/RaoFoundation/subtensor) (`sdk/python`), which ships as Bittensor 11. | [archived README](https://github.com/opentensor/bittensor/blob/master/README.md) |
| 2 | Localnet image `ghcr.io/opentensor/subtensor-localnet:devnet-ready` (learnbittensor guide) | The v11 docs use **`ghcr.io/raofoundation/subtensor-localnet:devnet`**. Tags: `devnet`, `testnet`, `main`/`latest`, `sha-<commit>`, `v<spec>`. | [local-development](https://www.bittensor.com/docs/guides/local-development) |
| 3 | `btcli subnet burn-cost --network test` gives the subnet creation cost (learnbittensor guide) | In v11, `btcli subnets burn-cost <netuid>` is the **neuron** registration price for one subnet. The subnet creation cost is **`btcli query subnet-registration-cost --network test`**, or `sub.subnets.subnet_registration_cost()` in Python. Running `btcli subnets burn-cost` with no netuid crashes in 11.3.11 (typer `AttributeError`). | `btcli subnets burn-cost --help`, checked live |
| 4 | Subnet creation is limited to one per 14400 blocks (learnbittensor guide) | Live testnet storage `SubtensorModule.NetworkRateLimit` = **720 blocks** (about 2.4 h at 12 s blocks) on 2026-12-11. The v11 tx reference says registrations are rate-limited **per coldkey**. We still treat the 14400-block figure as possible: the subnet is created **as soon as test TAO arrives**, so a long limit cannot push us past the Dec 20 target. | live query, [`register-subnet`](https://www.bittensor.com/docs/tx/register-subnet), [create-a-subnet](https://github.com/latent-to/developer-docs/blob/main/docs/subnets/create-a-subnet.md) |
| 5 | v9 CLI flags (`--wallet.name`, `--subtensor.network`) in learnbittensor guides | v11 uses `-w/--wallet`, `-H/--wallet-hotkey`, `-n/--network`, `--yes`, `--json`. A mutation without a TTY and without `--yes` exits 1 instead of hanging. | [migration: CLI](https://www.bittensor.com/docs/migration) |
| 6 | Axon / Dendrite / Synapse | **Gone in v11.** The SDK ships only `bt.http_auth.sign/verify` (btauth/1). Each subnet brings its own HTTP server and client. Chain side: `bt.ServeAxon` and `bt.SetWeights`. | [migration: Axon...](https://www.bittensor.com/docs/migration) |
| 7 | `subnet start` | v11: `btcli sudo start` or `btcli tx start-call --netuid N` (intent `bt.StartCall`). | [migration: command mapping](https://www.bittensor.com/docs/migration) |
| 8 | Windows | Windows is not supported natively: wallets work under WSL 2, and mining or validating is unsupported on Windows. All Wardmoth scripts run inside **WSL 2 Ubuntu** (or on a Linux VPS). | [mining](https://www.bittensor.com/docs/guides/mining), [migration: install](https://www.bittensor.com/docs/migration) |

## Install

```bash
python3 -m venv ~/.venvs/wardmoth
~/.venvs/wardmoth/bin/pip install "bittensor==11.3.11"   # library + btcli + wallet, one package
~/.venvs/wardmoth/bin/python -c "import bittensor as bt; print(bt.__version__)"   # 11.3.11
```

`bittensor-cli` and `bittensor-wallet` are superseded and must not be installed alongside it, because both own `btcli`. Source: [migration: packages](https://www.bittensor.com/docs/migration).

## Wallets (Python API, no password)

On-disk format is unchanged: `~/.bittensor/wallets/<name>/{coldkey,coldkeypub.txt,hotkeys/<hotkey>}`. Source: [migration: wallets](https://www.bittensor.com/docs/migration).

```python
from bittensor import wallets as W
w = W.create(
    name="wardmoth-owner", hotkey="default", use_password=False,
    coldkey_crypto_type=W.CRYPTO_SR25519,
    on_mnemonic=lambda kind, mnemonic: None,   # replaces the default stdout echo
)
print(w.coldkeypub.ss58_address)
```

Checked in 11.3.11 source: `wallets.create(..., on_mnemonic=...)` "replaces the default plain-stdout echo of the mnemonics", so passing a no-op means the mnemonic is never printed. The default crypto type is `1` (sr25519). Hashed key types must be registered on chain before they receive funds, so Wardmoth uses plain sr25519 only.

Wardmoth wallets live in WSL `~/.bittensor/wallets` (directory mode 700), never inside the repo. `.gitignore` also blocks `wallets/`, `.bittensor/`, `coldkey*` and `hotkey*`.

## btauth/1 request signing

Normative spec: [signed requests](https://www.bittensor.com/docs/guides/signed-requests). Checked signatures in 11.3.11:

```text
bt.http_auth.sign(wallet, *, method, path, body=b"", receiver_ss58=None, nonce_ns=None) -> dict[str, str]
bt.http_auth.verify(headers, body, *, method, path, self_hotkey_ss58, expected_crypto_type=None,
                    max_age=10.0, allowed_skew=2.0, require_receiver=True, nonce_store=None, now_ns=None) -> Caller
```

- Headers: `X-Bittensor-Version: 1`, `X-Bittensor-Hotkey`, `X-Bittensor-Receiver`, `X-Bittensor-Nonce` (unix **nanoseconds**), `X-Bittensor-Crypto` (omitted for sr25519), `X-Bittensor-Signature` (`0x` + hex).
- Signed payload is 8 lines joined by `\n`: `btauth/1`, scheme, METHOD, request target (percent-encoded path + `?query`, exactly as sent), sha256(raw body) hex, nonce, sender ss58, receiver ss58 (or `-`).
- Verification order: shape, receiver, freshness (10 s back, 2 s ahead by default), signature, then replay (`(hotkey, nonce)` store, consulted only after the signature verifies).
- Errors: `MalformedAuth`, `WrongReceiver`, `StaleRequest`, `ReplayedRequest`, `BadSignature` (all `AuthError`), safe to return to the caller.
- Never copy `X-Bittensor-Crypto` into `expected_crypto_type`. Configure trusted sender schemes from the metagraph with `bt.http_auth.configure_verifier(my_hotkey, trusted_sender_schemes={hk: bt.CRYPTO_SR25519})`.
- FastAPI: hash `await request.body()` **before** parsing, and rebuild the target from `scope["raw_path"]` + `scope["query_string"]`.
- httpx: sign in an `httpx.Auth.auth_flow` with `request.url.raw_path`. Transport-level retries resend the same nonce and are rejected as replays, so retry at the application level.
- Golden vector: `build_payload(...)` and the ed25519 signature `0x1a6b6319...2f704` in the guide are used in Wardmoth's tests.
- Multi-process servers must supply a shared `NonceStore`. Wardmoth's miners are single-process and use `InMemoryNonceStore`, and the validator keeps its own SQLite nonce table for replies.

## ServeAxon (publish the miner endpoint)

```python
bt.ServeAxon(netuid: int, ip: str, port: int, protocol: int = 4, version: int = 1)
```

```bash
btcli tx serve-axon --netuid N --ip 203.0.113.7 --port 8091 -w wallet -H hotkey
```

Signed by the hotkey, which must be registered. It writes `ip:port` to chain only and starts no server. It is rate-limited. Validators read it back as `MetagraphNeuron.axon` (`"ip:port"` or `None`). Source: [mining §4](https://www.bittensor.com/docs/guides/mining), [`serve-axon`](https://www.bittensor.com/docs/tx/serve-axon).

## set_weights

```python
bt.SetWeights(netuid, uids=None, weights=None, mechid=0, version_key=0, for_hotkey=None, raw_u16=False)
bt.set_weights(netuid, {uid: w}, wallet=..., hotkey=..., network="test")   # blocking helper, raises on failure
```

- Weights are relative floats. Clipping to `max_weight_limit`, normalisation and u16 quantisation happen in the SDK (`bittensor.intents.normalize`).
- The SDK auto-selects plain or timelocked commit-reveal based on the subnet setting. No manual reveal is needed.
- Rate limit: `WeightsSetRateLimit` (default 100 blocks). It requires a validator permit (top-K by stake weight, K = `MaxAllowedValidators`, set to 64 on new subnets) and stake >= `StakeThreshold`. **Testnet `StakeThreshold` = 0** (live, 2026-12-11). The subnet owner's UID always gets a permit.
- `version_key` defaults to 0 in v11.

Source: [validating](https://www.bittensor.com/docs/guides/validating).

## Localnet

Official image (fast blocks, 0.25 s, by default):

```bash
docker run --rm --name local_chain -p 9944:9944 -p 9945:9945 ghcr.io/raofoundation/subtensor-localnet:devnet
```

- A fresh localnet has subnet 0 (root) and subnet 1. `//Alice` (`5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY`) is pre-funded with 1,000,000 TAO.
- Network name `local` resolves to `ws://127.0.0.1:9944`, and `BT_CHAIN_ENDPOINT` overrides it.
- Fast blocks run everything measured in blocks 48x faster.
- Docs loop: wallets, then `tx transfer` from alice, `tx register-subnet`, `tx start-call`, `tx burned-register`, and `query metagraph`.

**Docker is not installed on this dev machine**, and WSL `sudo` needs an interactive password. `scripts/localnet.sh` therefore uses Docker when it is present. Otherwise it runs the **same official image** without Docker: `scripts/fetch_localnet_image.py` pulls `ghcr.io/raofoundation/subtensor-localnet:devnet` from the registry, verifies every layer's sha256, unpacks it safely, and runs the image's own `node-subtensor` binary and chainspec. Image used on 2026-12-11: config `sha256:0f01fbb502e4...`, source revision `91ecc5cc1ee943ff2c783c0cca64ef49795f0ad8`.

## What T2 showed on localnet (2026-12-11)

- **MEV Shield is mandatory for burned registration in 11.3.11.** The `BurnedRegister` intent has `mev_shield_required`, and `submit_call` refuses a raw `burned_register` (it demands `register_limit`, which is also forced through the shield). On 0.25 s fast blocks the shielded inner call sometimes misses its era (`ErrorCode.EXPIRED` / `ShieldInnerExpired`), or `MevShield.NextKey` is briefly missing. Resubmitting succeeds, so `scripts/bootstrap_localnet.py` retries both. Other intents are sent with `shielded=False` on localnet.
- `sub.block_info(0)` fails on the localnet node ("State discarded"). The genesis hash is read with the plain JSON-RPC `chain_getBlockHash(0)` instead.
- Localnet subnet creation costs τ1000, doubling with each new subnet, so reruns adopt the subnet the owner already holds.
- **Commit-reveal is on by default** for a new subnet (`commit_reveal_enabled = True`, `weights_rate_limit = 100`). `bt.SetWeights` auto-chose the timelocked commit (`reveal_round` returned). The chain revealed it from drand and Yuma paid miners in exactly the committed ratio (0.5/0.2/0.1/0.1/0.1 → 10.25/4.10/2.05/2.05/2.05 α). The whole chain-side loop works on localnet.
- With fewer than 64 neurons every neuron gets a validator permit, so miners hold permits too. This matters for the collusion analysis in T13.

## Testnet subnet creation

```bash
btcli query subnet-registration-cost --network test --json      # cost to create a subnet
btcli tx register-subnet -w wardmoth-owner -H default --network test        # waits for NetworkAdded, returns netuid
btcli tx start-call --netuid N -w wardmoth-owner --network test             # activate emissions (after the activation delay)
btcli tx burned-register --netuid N -w <wallet> -H <hotkey> --network test  # each validator / miner
```

**Wardmoth is netuid 705 on the test chain**, created 2026-12-12 at block ~8647200 for τ1.0. `StartCall` succeeded at once (`StartCallDelay` = 0). Read from the chain that day: `BurnHalfLife` 360 blocks, `BurnIncreaseMult` 1.26, `MinBurn` τ0.0005, `ImmunityPeriod` 5000 blocks, `Tempo` 360, `MaxRegistrationsPerBlock` 1. A new subnet's registration price started near τ1. Storage is read with `sub.query(bt.storage.SubtensorModule.<Item>, [netuid])`.

The public endpoint `wss://test.finney.opentensor.ai:443` often misses the WebSocket handshake or drops an idle connection; anything long-running needs retries, and nothing latency-sensitive may wait on it.

**There is no second testnet endpoint to fall back to.** `bittensor/settings.py` in 11.3.11 lists fallbacks for `finney` and `archive` only, and says networks without public alternatives (`test`, `local`) have none. `subnet/chain.py` keeps `TESTNET_ENDPOINTS` as a list and passes all but the first as `fallback_endpoints`; it holds the one address above. An endpoint is added there only once it is documented here. Checked 2026-12-14: 440 failed connections (handshake timeout, refused, name not resolving) left no socket or thread behind in the client.

Python intents: `bt.RegisterSubnet()`, `bt.StartCall(netuid=)`, `bt.BurnedRegister(netuid=, hotkey_ss58=None, max_burn_tao=None)`.

The creation cost becomes the subnet's initial TAO pool reserve (sunk). It doubles after each new subnet and decays back. Sources: [`register-subnet`](https://www.bittensor.com/docs/tx/register-subnet), [local-development](https://www.bittensor.com/docs/guides/local-development).

### Live testnet numbers (2026-12-11, block ~8,637,275)

| Item | Value | How checked |
| --- | --- | --- |
| Subnet creation cost | **τ1.000000000** | `btcli query subnet-registration-cost --network test --json` and `sub.subnets.subnet_registration_cost()` |
| `NetworkRateLimit` | 720 blocks | `sub.query(bt.storage.SubtensorModule.NetworkRateLimit, [])` |
| `StakeThreshold` | 0 | same accessor |
| Subnets on testnet | 703 (netuid up to 702) | `sub.subnets.all()` |
| Starting neuron registration price on a new subnet | τ1.0 (`DefaultNeuronBurnCost` = 1,000,000,000 rao, set in `register_network`) | [`pallets/subtensor/src/subnets/subnet.rs`](https://github.com/RaoFoundation/subtensor/blob/main/pallets/subtensor/src/subnets/subnet.rs), [`lib.rs`](https://github.com/RaoFoundation/subtensor/blob/main/pallets/subtensor/src/lib.rs). Matches live subnet 702 (τ1.78 after 3 registrations and some decay). |
| Price dynamics | x1.26 per registration, halves every 360 blocks, floor `min_burn` τ0.0005 | [registration burn](https://www.bittensor.com/docs/guides/mining/burn) |

### Test TAO request

Six registrations (1 validator + 5 miners) back to back, starting at τ1.0 and multiplying by 1.26 each time, cost at worst:
1 + 1.26 + 1.5876 + 2.000376 + 2.52047376 + 3.17579694 = **τ11.54424670**.

| Line | τ |
| --- | --- |
| Subnet creation | 1.00000000 |
| 6 neuron registrations (worst case, no decay) | 11.54424670 |
| Subtotal | 12.54424670 |
| +20% buffer | 2.50884934 |
| **Total to request** | **15.05309604 → ask for 15.06** |

Spacing registrations cuts this a lot: after paying `p` the price is `1.26p` and takes about 24 minutes to fall back to `p`. I measured the x1.26 jump and the 360-block halving on the local chain (2026-12-11). With a wait-for-price target of τ0.1 the six registrations cost about τ0.6, and the planned use drops to about τ3.6 and the request is τ6 with a retry margin (see docs/TESTNET_PLAN.md). The buffer also covers transaction fees.

**Stake note (checked on localnet in T2):** the subnet owner's hotkey (UID 0) always holds a validator permit and accrues alpha from owner emissions (about 570 α within minutes on fast-block localnet). A separate validator hotkey needs some stake to carry weight in Yuma consensus. On localnet we staked τ100. On testnet, `StakeThreshold` is 0, so even a small stake (1-2 τ) works. The fallback is to run the validator on the owner hotkey.

## Uncertain or unverified

- The brief mentions a "Taoswap faucet" for test TAO. I could not verify it from the official docs. The learnbittensor guide points to the Bittensor Discord, and the organisers are now sending test TAO.
- `NetworkRateLimit` is a root-settable value, so it can change before we register.
