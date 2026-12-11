# Wardmoth

**A Bittensor subnet where miners race to flag malicious npm and PyPI releases within minutes of publication.**

Validators score every prediction against delayed ground truth (OSV `MAL-` advisories and registry takedowns), so the incentive mechanism rewards calibrated, early, original detection and cannot be gamed by copying or spamming. A web dashboard, a public HTTP API and an MCP server sit on top, so developers and coding agents can check a package before installing it.

> Status: under active construction for the 2026 Bittensor Global Hackathon (Track 1: Build a Subnet). See [docs/PROGRESS.md](docs/PROGRESS.md).

## The problem

_To be written (T14)._

## How the mechanism works

_To be written (T6, T14). Full formulas will live in [docs/MECHANISM.md](docs/MECHANISM.md)._

## Repository layout

| Folder | Purpose |
| --- | --- |
| `subnet/` | Protocol, validator, miner, scoring |
| `feeds/` | Live npm and PyPI release streams, safe downloader |
| `groundtruth/` | OSV malicious-package labels, registry takedowns, replay sets |
| `api/` | Public HTTP API (FastAPI + SQLite) |
| `mcp/` | MCP server for coding agents |
| `web/` | Dashboard (static build) |
| `attacks/` | Scripted cheating miners used to stress the mechanism |
| `scripts/` | Reproducible localnet and testnet setup |
| `docs/` | Mechanism, Bittensor 11 notes, audit, pitch |

## Local setup

Bittensor 11 does not run natively on Windows, so use Linux, macOS or WSL 2 (Ubuntu). One command creates the Python environment, starts a local subtensor chain, makes throwaway wallets, registers a subnet, and registers one validator and five miners:

```bash
bash scripts/localnet_up.sh          # 0.25 s blocks; add --slow for real 12 s blocks
bash scripts/localnet_down.sh        # stop the chain
```

- The chain is the official `ghcr.io/raofoundation/subtensor-localnet:devnet` image. Docker is used when installed. Without Docker, `scripts/fetch_localnet_image.py` pulls the same image, checks every layer digest, and runs its own node binaries.
- Localnet wallets live in `~/.wardmoth/wallets/localnet` (no password, never committed) and are funded from the public `//Alice` dev account.
- The subnet id and every neuron's UID and hotkey are written to `~/.wardmoth/localnet-state.json`.

## Testnet

NetUID: _not yet created (T9)._

## License

MIT. See [LICENSE](LICENSE).
