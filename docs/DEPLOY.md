# Deployment

The testnet subnet (netuid 705) runs on **one laptop** under WSL 2, and the public dashboard is a static copy on GitHub Pages that shows the last exported snapshot when the laptop is off. No server has been rented; a costed plan for one is below and nothing in it has been bought. The organisers confirmed that a snapshot-based setup is acceptable when judges get clear instructions; those are in [JUDGES.md](JUDGES.md).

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
- The validator and miners start and keep working while the chain endpoint is unreachable, using the miners last seen there. They try the chain again after 5 s, 10 s, 20 s and so on up to 5 minutes, each shortened by a random share of up to half. An outage of two minutes or more is shown on the Network page as **chain unreachable**, apart from the laptop sleeping.
- A service that keeps dying is started again after 30 s, 1, 2, 4 and then every 5 minutes, not every 30 seconds.
- The keep-awake script also counts open sockets every five minutes (on the Network page), and records it when Windows runs out of outgoing ports.
- State is in SQLite and the ledger continues its hash chain. Challenges cut off mid-window are voided for everyone, and the void is written to the ledger.
- After a pause (sleep or outage) the validator opens at most 8 challenges at a time and drops registry re-checks more than 30 minutes overdue. Without that, hours of them fired at once and the miners could not answer (seen 2026-12-13 after a 10-hour sleep).
- **Seen in practice:** the laptop rebooted on 2026-12-13 at 11:18 local time. The stack was running again 44 seconds after boot, six unfinished challenges were voided, and a snapshot was published at 11:24.
- Memory: about 0.4 to 0.6 GB for supervisor, API, miners and validator together.

### The outage of 2026-12-14

From 03:01 to 06:57 local time the laptop was awake and the chain was out of reach: the miners' chain client failed 201 times in a row, and only one fresh connection got through, which dropped 48 seconds later.

- **The first errors** were timeouts, not refusals: a DNS lookup by an unrelated program at 02:38, then from 03:01 the chain's websocket handshake, npm, PyPI and OSV (read timeouts and TLS connections cut off). Until 03:46 that points at the laptop's internet connection, not at the chain endpoint alone; Wi-Fi stayed associated, and why the link behind it failed is not recorded. After 03:46 only the chain was being tried, so a failing link cannot be told apart from a failing endpoint.
- **Data use.** Bytes received and sent are counted per source and written hourly to `traffic.jsonl`; a daily budget (`--daily-mb`, 1000 by default) paces ordinary updates, then stops PyPI, then pauses the feeds until midnight UTC without stopping the validator. See [DATA_USE.md](DATA_USE.md); the Network page shows it.
- **Slow network.** Once a minute the validator times a name lookup and a websocket connection to the chain endpoint (`network.jsonl`). Three slow timings in a row (lookup 1 s or more, or failed; connection 3 s or more) make a slow stretch, which the Network page shows apart from sleep and from chain outages. An endpoint that does not answer while lookups are quick counts as the chain's outage.
- **The endpoint also fails on its own.** At 20:22 the same evening both processes lost it in the same second and could not reconnect for 6 minutes, while npm answered normally. The fixed code kept running through it and logged it.
- **A restart can lose the first start.** After a restart at 20:30 the same day, the supervisor started by the autostart died before writing a line, while WSL was still booting; why is not established. The autostart now checks 30 seconds later and starts it again.
- **What made it total** was our code. At 03:46 the watchdog restarted the validator because a feed poll had hung for 15 minutes, and the old start-up code exited when it could not reach the chain. The supervisor started it again every 30 seconds.
- **Ports:** Windows ran out of UDP ports at 04:37 and TCP ports at 05:47, after the failures had begun. The events name no program and nothing was counting then. Windows logged these events on 49 separate days between 2026-10-12 and 2026-12-14, nearly all before this project existed (first commit 2026-12-11). A sample on the afternoon of the 14th showed under 200 of 16,384 ports in use, mostly by a web browser, and no growth in our services.

## Plan: an always-on server (nothing bought)

**Why.** The validator is up about 24.5% of the time. The real-world gate needs 20 distinct malicious releases in 14 days; with the selection added on 17 December the measured rate is 17.2 per window at 27% uptime, 22.0 at 60% and 28.8 at 90% ([MECHANISM.md](MECHANISM.md#what-the-burn-costs)). So uptime is the one input that decides whether the gate can open before judging ends on 16 January 2027. Even a server started today could not open it before Checkpoint #2 (22 December).

**What it has to run** (measured on the laptop on 17 December, resident memory): validator 188 MB, API 166 MB, the six miners in one process 457 MB, supervisor 4 MB; 815 MB in all. CPU averages about a quarter of one core (miners 13.6%, validator 6.1%, API 1.9% of a core), with bursts while archives are unpacked. The data directory is 244 MB after four days; the ledger grows about 35 MB a day, so about 1.2 GB more by 16 January. Network: the validator is held to 1 GB a day received (about 30 GB a month); the API and miners add little.

**Smallest size that fits.** 2 vCPU and 2 GB of RAM with 2 GB of swap leaves about 1 GB free for the system and a burst. One vCPU would queue challenges behind unpacking; 4 GB removes the swap. Disk: 10 GB is enough to 16 January, 40 GB is what most plans come with.

**x86 or ARM.** Both work on paper. Every dependency of `pyproject.toml` resolves to a binary wheel for 64-bit ARM (CPython 3.12, `manylinux_2_28_aarch64` or `manylinux2014_aarch64`: `bittensor` 11.3.11, `bittensor-core`, `cryptography`, `tree-sitter` and the rest; checked on 17 December by asking pip to resolve them, nothing installed or run). That does not show it runs: the first thing to do on an ARM machine is the test suite (about two minutes here).

| Option | Size | Architecture | Per month | Source, read 17 December 2026 |
| --- | --- | --- | --- | --- |
| Oracle Cloud Always Free | up to 2 Ampere A1 cores and 12 GB RAM (1,500 core-hours and 9,000 GB-hours a month), 200 GB of block storage in all (47 GB minimum boot volume), 10 TB outbound | ARM | **0** | [Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm) (page dated 2026-06-12), [Free Tier](https://www.oracle.com/cloud/free/) |
| DigitalOcean Basic Droplet | 2 GiB, 2 vCPUs, 60 GiB disk, 3,000 GiB transfer | x86 | **$18** ($0.02679 an hour) | [Droplet pricing](https://www.digitalocean.com/pricing/droplets) |
| DigitalOcean Basic Droplet | 2 GiB, 1 vCPU, 50 GiB, 2,000 GiB | x86 | $12 | same |
| DigitalOcean Basic Droplet | 4 GiB, 2 vCPUs, 80 GiB, 4,000 GiB | x86 | $24 | same |
| Hetzner Cloud, Cost-Optimized (CAX11: 2 Ampere cores, 4 GB; CX23: 2 Intel/AMD cores, 4 GB) | 40 GB NVMe | ARM, x86 | not read | [Cost-Optimized](https://www.hetzner.com/cloud/cost-optimized): the page shows no price and marks every plan "currently unavailable" when read |

Running the DigitalOcean 2 vCPU droplet from 20 December to 16 January, 27 days at the hourly rate, comes to $17.36 ($0.02679 × 24 × 27); the monthly price is the most a month can cost. A domain name for a public API with TLS is the only other cost and is optional: the dashboard keeps working from its snapshot without one. Its price has not been checked.

**Oracle Always Free: what to know first.**
- Oracle's page says an Always Free compute instance may be reclaimed if, over 7 days, its CPU (95th percentile), network and (on A1 shapes) memory use are all under 20%. This stack would sit at about 7% of 12 GB of memory and a small share of the CPU, so it may count as idle. Whether upgrading the account to Pay As You Go prevents that is not stated on the page and has not been checked. Padding the load to avoid it would be working around a provider's rule, so it is not part of this plan.
- A shortage of free ARM capacity ("out of host capacity") is documented and can last; the instance must be created in the account's home region.
- Signing up asks for account details and, in the usual flow, a payment method. That has not been checked here.

**Recommendation.** Try the Oracle Always Free ARM instance first: it costs nothing, and if it is reclaimed or unavailable the same steps work on the $18 DigitalOcean droplet, with no change but the architecture. Neither is created until you say so.

**What moves, and what does not.**

| Moves | How | Stays on the PC |
| --- | --- | --- |
| The code | `git clone` from the public repository | The subnet owner's wallet (`wardmoth-owner`: its coldkey and hotkey) |
| The validator's data directory: `ledger.sqlite`, `validator.sqlite`, `advisories.sqlite`, `requests.sqlite`, `artifacts/`, `private_catalog.json`, the traffic files | copied while the validator is stopped, after a WAL checkpoint | GitHub credentials and the publishing hold |
| The validator's and the six miners' hotkeys (`hotkeys/default`) and `coldkeypub.txt`, testnet only | `scp`, mode 700 | The validator's and miners' `coldkey` files, unless a hotkey-signed call turns out to need one (tested on the first start; then it stops and you decide) |
| The services | `deploy/` units, or `scripts/testnet.sh` | `wardmoth-private` and anything under it |

**Keeping the ledger unbroken.** A second validator with the same hotkey would write a different entry under the same number and break the chain, so there is never more than one.
1. On the PC: `bash scripts/testnet.sh stop`, and disable `scripts/autostart.ps1` so nothing starts it again. The downtime shows in `/v1/uptime` as it should.
2. Checkpoint the three databases (`PRAGMA wal_checkpoint(TRUNCATE)`), record the ledger head (`Ledger.head()`: number and hash) and the SHA-256 of `ledger.sqlite`, copy the directory, and compare both on the server.
3. On the server: `python -m scripts.audit_rounds --data-dir <the copy>`, then start the validator with the same hotkey and data directory and `--update-selection young --catch-up-hours 24` (the first start also reads what was skipped, which is the catch-up working as designed).
4. The first entry written there must carry the old head's hash as its previous hash: `python -m scripts.verify_ledger --api http://127.0.0.1:8001` checks the chain across the move, and the signed head and on-chain anchor continue from it.
5. Miners start with `--external-ip` set to the server's public address and announce it on chain again (a transaction with testnet TAO). Open the miner ports (8201 to 8206) to the validator only.
6. The hourly snapshot export either moves to the server with a deploy key limited to this repository's `gh-pages` branch, or stays on the PC and reads from the server's API. Say which.

**What would be bought, if you say yes:** one instance as above (the Oracle one is free; the DigitalOcean one is $18 a month, billed by the hour). Nothing else is needed to run it.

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
  --max-per-min 20 --update-selection young --blind-sample 0.01 --catch-up-hours 24 --synthetic-per-hour 24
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
