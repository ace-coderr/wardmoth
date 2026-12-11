# Wardmoth

**A Bittensor subnet where miners race to flag malicious npm and PyPI releases within minutes of publication.**

Every new release is a moth. Some carry fire. Validators challenge miners the moment a package appears, then pay for calibrated, early, original answers once the registries and security reviewers settle the truth, days later. On top sit a public HTTP API, an MCP server for coding agents, and a dashboard.

> Network: Bittensor 11.3.11 on the **test network only**. No real TAO is involved anywhere.
> Testnet NetUID: _not created yet; recorded here when the subnet is registered (see [docs/TESTNET_PLAN.md](docs/TESTNET_PLAN.md))._
> Progress by task: [docs/PROGRESS.md](docs/PROGRESS.md).

## The problem

Software supply-chain attacks arrive as ordinary releases. A typosquat, a hijacked maintainer account or a poisoned update is live for minutes to days before anyone files an advisory, and installs happen in the gap. Single scanners are a single point of failure, and static detectors trained once go stale as attackers adapt.

A subnet suits this problem because detection is a **race with a verifiable answer**. The truth arrives later and from third parties (OpenSSF malicious-packages advisories in OSV, and registry security takedowns), so nobody can fake a label, and miners can be paid for being right early.

## How the mechanism works

1. **Challenge.** The validator watches the npm and PyPI feeds. For each new release it signs a challenge (release, registry metadata, tarball URL, deadline) and sends it to every miner over `btauth/1`. Releases are re-asked at 30 min, 2 h and 6 h, so slow, thorough analysis can still earn.
2. **Answer.** A miner downloads the artifact, analyses it however it likes, and returns a probability of malice plus evidence, signed with its hotkey. The validator stamps arrival time itself and appends the answer to a hash-chained ledger.
3. **Judge.** After a maturity window, each release is labelled from third-party sources only. A release joins a scoring round only after its window has fully elapsed.
4. **Score.** A strictly proper rule, weighted so a miss costs four times a false alarm, measured against the best constant guess. Earlier stages count more. Answers that merely follow earlier ones earn nothing, across stages and across hotkeys.
5. **Pay.** An exponential moving average of skill sets weights (`weight ∝ EMA²`) once a miner has at least three scored rounds. Spammers, lazy miners and copiers score zero or below, so they carry no weight.

Everything above, with formulas and the attack-to-defence table, is in [docs/MECHANISM.md](docs/MECHANISM.md). Measured behaviour of the cheating miners is in [docs/ATTACKS.md](docs/ATTACKS.md).

## What is in the repository

| Folder | Purpose |
| --- | --- |
| `subnet/protocol/` | `btauth/1` signing, canonical encoding, signed prediction commitments, hash-chained ledger |
| `subnet/validator/` | Feed polling, challenge fan-out, labelling, rounds, weights, on-chain ledger anchors |
| `subnet/scoring/` | The scoring engine and its tests |
| `subnet/miner/` | Miner server, static analysis, feature extraction, logistic model and its training data |
| `feeds/` | npm and PyPI release streams and the hostile-archive-safe downloader |
| `groundtruth/` | OSV `MAL-` index, registry takedown labels, sealed replay sets |
| `attacks/` | Cheating miners used to stress the mechanism |
| `api/` | Public read-only HTTP API (FastAPI over the validator's SQLite) |
| `mcp_server/` | MCP server: `check_package`, `explain_risk`, `recent_alerts`, `verify_commitment` |
| `web/` | Static dashboard (eight pages) |
| `scripts/` | Localnet, testnet provisioning, dataset building, training, replay, experiments |
| `docs/` | Mechanism, Bittensor 11 notes, ground truth, feeds, testnet plan, detector, attacks, audit, pitch |

## Run it locally

Bittensor 11 does not run natively on Windows, so use Linux, macOS or WSL 2 (Ubuntu).

```bash
bash scripts/localnet_up.sh          # starts a local subtensor chain, makes throwaway wallets,
                                     # registers a subnet, 1 validator and 5 miners (0.25 s blocks)
python -m pytest -q tests            # unit tests (protocol, downloader, ground truth, scoring, model)
```

- The chain is the official `ghcr.io/raofoundation/subtensor-localnet:devnet` image. Docker is used when present; otherwise `scripts/fetch_localnet_image.py` pulls the same image, verifies every layer digest, and runs its node binaries directly.
- Local wallets live in `~/.wardmoth/wallets/localnet`, have no password and are never committed.

### The attack experiment

```bash
bash scripts/attack_experiment.sh start     # chain + validator + API + six miners
bash scripts/attack_experiment.sh status
```

One honest miner and five adversaries (always-flag, always-safe, copier, Sybil twin, late lookup) run on real npm and PyPI releases against real OSV labels. Results and raw logs are in [docs/ATTACKS.md](docs/ATTACKS.md).

### Public API

```bash
WARDMOTH_VALIDATOR_DATA=~/.wardmoth/experiment/validator \
  python -m uvicorn api.app:app --port 8000
curl 'http://127.0.0.1:8000/v1/check?ecosystem=npm&name=left-pad&version=1.3.0'
```

Endpoints: `/v1/check`, `/v1/feed`, `/v1/miners`, `/v1/rounds`, `/v1/ledger`, `/v1/replay`, `/v1/network`. Interactive docs at `/docs`. The API only reads; miner answers appear only after their challenge deadline.

### MCP server

```bash
python -m mcp_server --api http://127.0.0.1:8000                       # stdio
python -m mcp_server --transport http --port 8765 --api http://127.0.0.1:8000
```

`verify_commitment` checks a miner's sr25519 signature, the entry hash, the chain link and the validator's signed head itself, without trusting the API.

### Dashboard

```bash
python -m http.server 8088 --directory web     # then open http://localhost:8088
python web/build.py                             # regenerate the pages from web/src after editing
```

Pages: Live Feed, Package Check, Miner Board, Replay Lab, Attack Lab, Ledger (recomputes the hash chain in your browser), Network, Build. `web/config.js` points at the API.

## Safety of the analysis

Every downloaded package is treated as hostile. Packages are fetched and read, never installed, imported or executed. Extraction goes into an isolated temporary directory with hard caps on size, file count and compression ratio, and rejects path traversal, symlinks and special files. See [docs/FEEDS.md](docs/FEEDS.md) and `tests/test_download.py`.

## Honest limits

- Ground truth lags: advisories appear hours to weeks after a release, so a round only closes after a maturity window, and some malicious releases are never labelled.
- The detector is a small model trained on a modest set of real labelled releases. Its held-out numbers, and what they do not show, are in [docs/DETECTOR.md](docs/DETECTOR.md).
- A malicious release that is never reported is indistinguishable from a benign one to the validator.

More in [docs/MECHANISM.md](docs/MECHANISM.md) (known limits) and [docs/AUDIT.md](docs/AUDIT.md).

## License

MIT. See [LICENSE](LICENSE).
