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

_To be written (T2)._

## Testnet

NetUID: _not yet created (T9)._

## License

MIT. See [LICENSE](LICENSE).
