# Deployment (always-on testnet)

Nothing here has been bought or started. The plan is one small Linux VPS (Hetzner CX23, CPX22 as fallback, see [TESTNET_PLAN.md](TESTNET_PLAN.md)) from about Dec 18 until at least Jan 17, so the subnet, validator and miners are live through judging.

## Processes

| Unit | What it runs | Notes |
| --- | --- | --- |
| `wardmoth-validator` | `python -m subnet.validator.main` | one instance, owns the ledger and the SQLite data directory |
| `wardmoth-api` | `uvicorn api.app:app` on 127.0.0.1:8000 | read-only on the validator's data directory |
| `wardmoth-miner@N` | `python -m subnet.miner.server` ports 8101-8106 | one honest miner and any adversaries kept for the Attack Lab |
| `wardmoth-mcp` | `python -m mcp_server --transport http --port 8765` | public MCP endpoint |
| Caddy | TLS, static `web/`, reverse proxy | `/v1/*` and `/health` to the API, `/mcp` to the MCP server |

The unit files are in [`deploy/`](../deploy). They run as an unprivileged `wardmoth` user, with `ProtectSystem=strict`, `NoNewPrivileges` and a private tmp, since the services open hostile archives. Package contents are read as text and never executed.

## Setup

```bash
sudo useradd -m -s /usr/sbin/nologin wardmoth
sudo -u wardmoth git clone https://github.com/ace-coderr/wardmoth ~wardmoth/wardmoth
cd ~wardmoth/wardmoth && sudo -u wardmoth bash -c 'python3 -m venv ~/venv && ~/venv/bin/pip install -e .'
sudo cp deploy/*.service /etc/systemd/system/ && sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
sudo install -d -m 700 /etc/wardmoth     # per-miner env files: WALLET, NETUID, PORT, EXTERNAL_IP, STRATEGY, VALIDATOR_HOTKEY
sudo systemctl enable --now wardmoth-validator wardmoth-api wardmoth-mcp wardmoth-miner@1 caddy
```

Wallets are created on the server with `scripts/provision_subnet.py --network test` and stay in `~wardmoth/.bittensor/wallets` (mode 700, no password, testnet only). They are never copied into the repository, a backup or a chat.

### Miner flags worth knowing

A miner answers only validators it trusts. On a small subnet the default stake floor (10) would reject a validator staked with 2 test TAO, so name the validator explicitly:

```bash
python -m subnet.miner.server --wallet-name wardmoth-miner-1 --endpoint test --netuid <NETUID> \
  --port 8101 --external-ip <vps public ip> --strategy honest --allow-validator <validator hotkey>
```

### Validator flags (live values)

```bash
python -m subnet.validator.main --wallet-name wardmoth-validator --endpoint test --netuid <NETUID> \
  --data-dir ~/data/validator --maturity-hours 12 --stages 0,1800,7200,21600 \
  --max-per-min 6 --update-sample 0.05
```

The maturity window is **12 hours**, the same as the localnet experiment. A release is labelled, and joins a scoring round, 12 hours after publication. A miner needs 3 scored rounds before it earns weight, so the first emissions appear roughly a day after launch rather than weeks. The cost of the short window is label lag: in a sample of collected advisories about half arrived within 24 hours, so some malicious releases are scored as benign in their round. That is noise, not a bias toward any strategy ([MECHANISM.md](MECHANISM.md), section 10). Only npm is scored.

## Operations

- `journalctl -u wardmoth-validator -f` for the validator; `GET /health` for the API; the dashboard footer chip shows API reachability and the chain block.
- The validator is idempotent across restarts: state lives in SQLite, the ledger continues its hash chain, anchors resume.
- Back up `~wardmoth/data/validator` (no keys in it). Never back up the wallets directory off the box.
- Disk: the downloader deletes every artifact after analysis; the OSV index and ledger grow by a few MB a day.

## Cost

Estimated, not yet confirmed or paid: CX23 about €8 and CPX22 about €23 for Dec 14 to Jan 17, excluding VAT. A domain is optional; without one the dashboard and API are served on the VPS's address.
