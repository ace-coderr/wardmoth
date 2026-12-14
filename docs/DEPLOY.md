# Deployment

The testnet subnet (netuid 705) runs on **one laptop** under WSL 2, and the public dashboard is a static copy on GitHub Pages that shows the last exported snapshot when the laptop is off. No server has been rented and none is planned. The organisers confirmed that a snapshot-based setup is acceptable when judges get clear instructions; those are in [JUDGES.md](JUDGES.md).

```bash
bash scripts/testnet.sh start     # validator, API on :8001 and the miners
bash scripts/testnet.sh status
bash scripts/testnet.sh stop
```

The miners advertise a private address, so only the validator on the same machine can reach them.

## Keeping it running

- `scripts/autostart.ps1` runs at logon: it starts the stack, checks it every five minutes and publishes a snapshot every hour.
- `scripts/testnet.sh` supervises the three processes (the six miners share one) and restarts any that dies or stops answering. The validator also exits on a chain call that never returns, so the supervisor can restart it.
- `scripts/keepawake.ps1`, started by the supervisor and by the autostart, holds a Windows "system required" request while the supervisor runs, so the machine does not idle-sleep. It also copies every sleep, wake and restart from the Windows event log, with its cause, into the uptime log (`/v1/uptime`, and the Network page). **The request cannot stop** Sleep chosen in the Start menu, a closed lid, the power or sleep button, a flat battery or a Windows Update restart; those are Windows settings.
- The validator and miners start and keep working while the chain endpoint is unreachable, using the miners last seen there; weights and ledger commitments are retried.
- State is in SQLite and the ledger continues its hash chain. Challenges cut off mid-window are voided for everyone, and the void is written to the ledger.
- After a pause (sleep or outage) the validator opens at most 8 challenges at a time and drops registry re-checks more than 30 minutes overdue. Without that, hours of them fired at once and the miners could not answer (seen 2026-12-13 after a 10-hour sleep).
- **Seen in practice:** the laptop rebooted on 2026-12-13 at 11:18 local time. The stack was running again 44 seconds after boot, six unfinished challenges were voided, and a snapshot was published at 11:24.
- Memory: about 0.4 to 0.6 GB for supervisor, API, miners and validator together.

The rest of this page is for anyone who wants to run the same services on a Linux server.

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
  --port 8101 --external-ip <server public ip> --strategy honest --allow-validator <validator hotkey>
```

### Validator flags (live values)

`/etc/wardmoth.env` holds `NETUID`, `PROVISIONAL_HOURS=12`, `FINAL_HOURS=168` and `VALIDATOR_HOTKEY`. The provisioning script writes these to `~/.wardmoth/testnet-deploy.env`.

```bash
python -m subnet.validator.main --wallet-name wardmoth-validator --endpoint test --netuid <NETUID> \
  --data-dir ~/data/validator --provisional-hours 12 --final-hours 168 --stages 0,1800,7200,21600 \
  --max-per-min 20 --update-sample 0.05
```

Scoring has two stages. A release is labelled and scored **provisionally 12 hours** after publication, and each round is **settled for good at 7 days**, with every label that has arrived by then ([MECHANISM.md](MECHANISM.md)). A miner needs 3 provisionally scored rounds before it earns weight. Only npm is scored.

To run the testnet validator and miners from a development machine (WSL or Linux) instead of a server:

```bash
bash scripts/testnet.sh start     # validator, API on :8001 and six miners
bash scripts/testnet.sh status
bash scripts/testnet.sh stop
```

The miners then advertise a private address, so only a validator on the same machine can reach them. Public miners and a public validator need the server.

## Operations

- `journalctl -u wardmoth-validator -f` for the validator; `GET /health` for the API; the dashboard footer chip shows API reachability and the chain block.
- The validator is idempotent across restarts: state lives in SQLite, the ledger continues its hash chain, anchors resume.
- Back up `~wardmoth/data/validator` (no keys in it). Never back up the wallets directory off the box.
- Disk: the downloader deletes every artifact after analysis; the OSV index and ledger grow by a few MB a day.
