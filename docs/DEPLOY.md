# Deployment

The testnet subnet (netuid 705) runs on **one laptop** under WSL 2, and the public dashboard is a static copy on GitHub Pages that shows the last exported snapshot when the laptop is off. No server has been rented; a costed plan for one is below and nothing in it has been bought. The organisers confirmed that a snapshot-based setup is acceptable when judges get clear instructions; those are in [JUDGES.md](JUDGES.md).

```bash
bash scripts/testnet.sh start     # validator, API on :8001 and the miners
bash scripts/testnet.sh status
bash scripts/testnet.sh stop
```

The miners advertise a private address, so only the validator on the same machine can reach them.

## Keeping it running

- `scripts/autostart.ps1` owns the stack and the hourly publisher, and one Windows scheduled task, **Wardmoth autostart**, keeps it running. Install or remove it with `scripts\install_autostart.ps1` (`-Remove` takes it away). It runs for the current user while logged on, with no stored password and no administrator rights: at logon (after 30 seconds), 60 seconds after a wake from sleep or hibernation, and every minute; if it fails it is started again every minute, and it is not stopped on battery or when the machine is idle. A copy that finds the loop already beating does nothing, so starting it twice never makes a second loop. Otherwise it gives an existing loop a minute to beat (it has not yet, just after a wake), then starts the loop, **checks within 60 seconds that it is running and beating, and starts it again, up to three tries**, logging each try to `%USERPROFILE%\.wardmoth\autostart.log`. The loop beats at least every 30 seconds, also while an export is under way, and every minute runs `scripts/testnet.sh ensure 60`, which starts the supervisor if it is not running and waits for it and all three services. So a stopped loop or supervisor is back within about two minutes, and a stopped validator, miner process or API within the supervisor's 30 seconds (longer if it keeps dying, below).
- **Every gap is logged with its cause.** When a loop starts and the last beat is more than two minutes old, `scripts/uptime_gaps.py` writes a note to the uptime log: a restart that nothing answered for N minutes (with how it was started again), or a loop that was not running with no restart in between. The API shows it as its own part of the gap, **not started after a restart**, next to *laptop asleep* and *chain unreachable*. The Windows events (sleep, wake, restart and who asked for it) are copied by `keepawake.ps1` as before.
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

### The restart of 2026-12-17

The testnet was down from 16:12 to 19:45 UTC (3 h 33 min); the Windows System event log says why. Times are UTC.

| UTC | What Windows logged | Effect |
|---|---|---|
| 15:13 to 15:52 | Sleep chosen in the Start menu, woke by the power button | down 39 min; the stack and the publisher were still up afterwards |
| 16:08 | A restart with no request from a program (Kernel-Power 109, reason *Kernel API*), minutes after a game's anti-cheat driver service was installed; no Windows Update restart was pending (only Defender definitions were installed that day) | the stack and publisher did not come back |
| 16:25 to 18:28 | Sleep chosen in the Start menu, woke by the power button | down 2 h 03 min, nothing to blame but the sleep |
| 18:29 | A restart chosen from the Start menu (event 1074, *Other (Unplanned)*), an orderly shutdown | the stack and publisher did not come back |
| 19:45 | Started by hand | back |

**Why nothing came back after a restart:** there was no logon launcher at all. `autostart.ps1` said it ran at logon, but nothing started it; it only ever ran because it was started by hand. The scheduled task above is the fix. It was installed on 17 December and the loop's own check has been in place since. The two notes above (restart, and 75 minutes of nothing starting the stack after it) were added to the uptime log by hand from the event log and from `scripts/uptime_gaps.py`; later ones are written by the loop itself.

### The sleeps of 17 to 18 December

From 19:45 UTC on 17 December to 11:40 UTC on 18 December (15 h 55 min) the stack was up 3 h 20 min. The laptop was asleep for every minute of the rest, and never awake with the stack down.

| UTC | What Windows logged | Down |
|---|---|---|
| 23:02:49 to 02:03:01 | Sleep chosen in the Start menu | 3 h 00 min |
| 02:03:04 to 11:36:56 | At 02:02:56 the laptop woke for 3 seconds and went to hibernation (the power plan's fixed timeout from sleep); the power button woke it at 11:36 | 9 h 34 min |

After the wake the chain could not be reached for 2 minutes (11:36:22 to 11:38:28) while the network came back; the stack was running and the validator kept going. The keep-awake request cannot stop a Sleep chosen from the Start menu. The hibernation after three hours is a power-plan setting, which this project does not change.

The Network page now lists each of the last 7 UTC days with its up share and what the downtime was; `/v1/uptime` carries the same as `days`. The "chain unreachable" part no longer counts time when nothing was running to try the chain (it had counted the 75 minutes of 17 December twice).

## Plan: an always-on server (nothing bought)

**Why.** The validator is up about 24.5% of the time. The real-world gate needs 20 distinct malicious releases in 14 days; with the selection added on 17 December the measured rate is 17.2 per window at 27% uptime, 22.0 at 60% and 28.8 at 90% ([MECHANISM.md](MECHANISM.md#what-the-burn-costs)). So uptime is the one input that decides whether the gate can open before judging ends on 16 January 2027. Even a server started today could not open it before Checkpoint #2 (22 December).

**What it has to run** (measured on the laptop on 17 December, resident memory): validator 188 MB, API 166 MB, the six miners in one process 457 MB, supervisor 4 MB; 815 MB in all. CPU averages about a quarter of one core (miners 13.6%, validator 6.1%, API 1.9% of a core), with bursts while archives are unpacked. The data directory is 244 MB after four days; the ledger grows about 35 MB a day, so about 1.2 GB more by 16 January. Network: measured at 551 MB per 24 hours of uptime counted for the validator (55% of its 1,000 MB daily budget; window 17 December 13:00 to 20 December 23:47 UTC, 24.25 hours up), which is about 17 GB over 30 days at full uptime. Shorter windows ran higher (1.05 to 1.35 GB) because they were short and began just after restarts. The budget holds it to 1 GB a day, about 30 GB a month, at most. The miners add 106 MB per 24 hours of uptime on the same machine, which is not network traffic; the API adds little.

**Smallest size that fits: 1 vCPU and 2 GB passes** (measured 17 December; the 2 vCPU row in the table below is the comfortable size, not the minimum). The whole stack was pinned to a single core of the laptop (`taskset`, supervisor first so its children inherit it) and given the worst case on top of itself: a catch-up over a full 24 hours of the changes feed (it read about 74,800 feed rows, then 7,070 first-revision names and as many package documents, and challenged 8 first releases, in 36 minutes), and at the same time the full test suite. Samples every 2 seconds.

| | Measured | Against 1 vCPU / 2 GB |
| --- | --- | --- |
| Resident memory, validator | 138 MB in the 24-hour catch-up (it did not grow with it); 188 MB highest seen on other days | |
| API | 180 MB | |
| Six miners, one process | 159 MB after a restart, 454 to 483 MB after days up (it grows) | |
| **Services together, worst** | **about 855 MB** (188 + 180 + 483 + 4) | |
| Test suite | 169 MB peak, 178 s on one core (92 s unpinned) | |
| Operating system | about 350 MB (this machine's used memory with the services subtracted; a server image is of the same order, not measured) | |
| **Worst case together** | **about 1.4 GB** (services 855 + suite 169 + system 350) | **about 600 MB (30%) free of 2 GB**; about 800 MB (40%) with the suite not running |
| CPU, whole stack | mean 0.19 of a core over the run; validator 0.04, API under 0.01, miners 0.06 (0.12 while reading the feed pages) | **about 5 times the average** |
| CPU, bursts | the miners' process reached 1.1 cores for 2 seconds; the whole machine peaked at 1.2 cores and was at 1.08 cores or more for 5% of the time while the suite ran; during the catch-up's document phase it was at 0.53 at the 95th percentile | the core is full for seconds at a time and was never a queue for minutes |
| What did not change | 6 of 6 miners answered in 77% of challenges on one core (127 of 164), against 77% (290 of 377) and 82% (152 of 185) in two windows before; the one that misses is the deliberately late miner. No error, no voided challenge, ledger head continuing. | |
| What the catch-up cost on the wire | about 15 MB for the whole 24 hours (documents were about 2 kB each; 46% of the names it fetched were first published over a day ago, which is waste but small) | the day's budget has room for it |

**Verdict: yes, with those margins: 30 to 40% of memory and about five times the average CPU.** Three conditions, all cheap: 2 GB of swap on the disk (it was not needed here, but 30% is the whole margin); run the test suite *before* the services start on the first boot, not beside them, since together they are the 1.4 GB case; and expect the first `pip install` to be the one thing not measured (it ran before this stack existed and was not sampled).

What this does not show: the laptop core is faster than a shared cloud vCPU, and Akamai's `Linode 2 GB` is a shared one, so the same work may take up to a few times longer there. Nothing in the measurement shows a deadline depending on that (answers did not change when the work took twice as long), but it is the one input I could not test without renting the machine. If it does turn out slow, the next size ($24, 2 vCPU, 4 GB) is a resize, not a rebuild.

**x86 or ARM.** Both work on paper. Every dependency of `pyproject.toml` resolves to a binary wheel for 64-bit ARM (CPython 3.12, `manylinux_2_28_aarch64` or `manylinux2014_aarch64`: `bittensor` 11.3.11, `bittensor-core`, `cryptography`, `tree-sitter` and the rest; checked on 17 December by asking pip to resolve them, nothing installed or run). That does not show it runs: the first thing to do on an ARM machine is the test suite (about two minutes here).

Cheapest plan at each provider with at least 2 vCPUs and 2 GB, priced for 30 days (720 hours) of use. Read on 17 December 2026 from each provider's own pricing page; none of these prices is an offer, and taxes are not included.

| Provider and plan | vCPU, RAM, disk, transfer | Architecture | 30 days | Source |
| --- | --- | --- | --- | --- |
| Oracle Cloud, Always Free Ampere A1 | up to 2 OCPUs and 12 GB in all (1,500 OCPU-hours and 9,000 GB-hours a month), 200 GB block storage (47 GB minimum boot volume), 10 TB outbound | ARM | **$0** | [Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm) (page dated 2026-06-12) |
| Vultr, Cloud Compute Regular `vc2-2c-2gb` | 2 vCPU, 2 GB, 65 GB SSD, 3 TB | x86 | **$15** ($0.021 an hour; 720 hours is $15.12, so the monthly price applies) | [Vultr compute pricing](https://www.vultr.com/pricing/compute/) ("last updated December 10, 2026") |
| DigitalOcean, Basic Droplet | 2 vCPU, 2 GiB, 60 GiB, 3,000 GiB | x86 | **$18** ($0.02679 an hour; 720 hours would be $19.29, so the monthly price applies) | [Droplet pricing](https://www.digitalocean.com/pricing/droplets) |
| Hetzner Cloud, Regular Performance `CPX22` (2 vCPU AMD, 4 GB, 80 GB NVMe), Helsinki | 20 TB (the traffic tier in that data) | x86 | **€16.49** ($19.49), incl. IPv4 | [Hetzner price calculator data](https://www.hetzner.com/_resources/app/data/bench/cloud_data.json), shown by the [Cloud page](https://www.hetzner.com/cloud/). **Every plan page says "currently unavailable", so it cannot be ordered today.** CPX11 (2 vCPU, 2 GB) is listed only for the US sites, at €17.49 ($20.49). The cheaper Cost-Optimized plans (CAX11, CX23) carry no price and are marked unavailable. |
| Akamai Cloud (Linode), Shared CPU `Linode 4 GB` | 2 vCPU, 4 GB, 80 GB, 4 TB | x86 | **$24** ($0.036 an hour) | [Akamai cloud CPU pricing](https://www.akamai.com/cloud/pricing/cpu) (North America prices). `Linode 2 GB` has 1 vCPU, at $12. |

With one vCPU instead of two (measured to work, see above): Vultr `vc2-1c-2gb` $10, DigitalOcean 2 GiB $12, Akamai `Linode 2 GB` $12. It passes the measurement above, so it is an option, not just a floor. Running a paid plan from 20 December to 16 January is 27 days: DigitalOcean $17.36, Vultr $13.61 at the hourly rate. A domain name for a public API with TLS is the only other cost and is optional (the dashboard keeps working from its snapshot without one); its price has not been checked.

**Oracle Always Free: idle reclamation, upgrading and signup (read 17 December 2026).**
- **The rule.** "Idle Always Free compute instances may be reclaimed by Oracle." An instance is idle if, during a 7-day period, CPU utilization at the 95th percentile is below 20%, network utilization is below 20%, and (A1 shapes only) memory utilization is below 20% ([Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)). All three conditions must hold, so keeping one of them at or above 20% keeps the instance out of the rule.
- **What it means here.** On the full 2 OCPU / 12 GB shape this stack would use about 7% of the memory and about 12% of the CPU on average, so it would count as idle on all three. Sizing the instance to the load instead (2 OCPUs and 3 GB; the A1 shape is flexible, so the memory is chosen freely: 815 MB is about 27% of 3 GB) puts memory above the line, which is enough on its own because all three conditions must hold. How Oracle measures memory is not stated (whether page cache counts), so this is a sizing judgement, not a guarantee; after the first week the instance's own utilization graphs show the margin. Adding load to dodge the rule is not part of this plan.
- **Does upgrading to Pay As You Go prevent it?** Neither the resources page nor the [Free Tier FAQ](https://www.oracle.com/cloud/free/faq/) says so. They say that upgraded accounts keep Always Free resources free ("Oracle doesn't charge for Always Free resources after you upgrade"), that paid accounts get support and different capacity limits, and that resources "identified as Always Free will not be reclaimed" when a *Free Trial* expires, which is a different rule. So I cannot confirm that upgrading removes the idle rule; treat it as not documented. The rule is worded for Always Free instances; an instance above the Always Free limits is a paid one, which I have not priced.
- **Signup.** One Free Trial or Always Free account per person; creating more is prohibited; contact and billing details must be accurate. A credit or debit card is required for identity verification (a temporary authorization hold, released by the bank in three to five days; no PIN debit cards, virtual, single-use or prepaid cards). The trial is US$300 of credit for up to 30 days; after it the Always Free resources continue. Accounts idle for 30 days or more may be treated as abandoned and suspended or terminated. Always Free-only customers get community support and no SLA. A shortage of free ARM capacity ("out of host capacity") is documented and can last; the instance must be created in the account's home region.
- You do the signup and the card entry. I will not create the account or enter any payment detail.

**Recommendation.** Try the Oracle Always Free ARM instance first, sized 2 OCPUs and 3 GB (Ubuntu), because it costs nothing; if it is reclaimed or no capacity appears, the same steps work on the $15 Vultr or $18 DigitalOcean plan, with only the architecture changing. Hetzner is the cheapest listed paid plan but cannot be ordered today. Nothing is created until you say so.

**What moves, and what does not.**

| Moves | How | Stays on the PC |
| --- | --- | --- |
| The code | `git clone` from the public repository | The subnet owner's wallet (`wardmoth-owner`: its coldkey and hotkey) |
| The validator's data directory: `ledger.sqlite`, `validator.sqlite`, `advisories.sqlite`, `requests.sqlite`, `artifacts/`, `private_catalog.json`, the traffic files | copied while the validator is stopped, after a WAL checkpoint | GitHub credentials and the publishing hold |
| The validator's and the six miners' hotkeys (`hotkeys/default`) and `coldkeypub.txt`, testnet only | `scp`, mode 700 | The validator's and miners' `coldkey` files, unless a hotkey-signed call turns out to need one (tested on the first start; then it stops and you decide) |
| The services | `deploy/` units, or `scripts/testnet.sh` | `wardmoth-private` and anything under it |

**Keeping the ledger unbroken** (the full runbook and a dry-run checklist are in [MIGRATION.md](MIGRATION.md)). A second validator with the same hotkey would write a different entry under the same number and break the chain, so there is never more than one.
1. On the PC: `bash scripts/testnet.sh hold validator` (and `miners`, `api`): it stops the service and nothing, neither the supervisor nor `scripts/autostart.ps1`, starts it again until `testnet.sh release`. Tried on 17 December: held for 9 minutes 31 seconds, the supervisor left it down, the ledger head did not move. The downtime shows in `/v1/uptime` as it should.
2. Checkpoint the three databases (`PRAGMA wal_checkpoint(TRUNCATE)`), record the ledger head (`Ledger.head()`: number and hash) and the SHA-256 of `ledger.sqlite`, copy the directory, and compare both on the server.
3. On the server: `python -m scripts.audit_rounds --data-dir <the copy>`, then start the validator with the same hotkey and data directory and `--update-selection young --catch-up-hours 24` (the first start also reads what was skipped, which is the catch-up working as designed).
4. The first entry written there must carry the old head's hash as its previous hash: `python -m scripts.verify_ledger --api http://127.0.0.1:8001` checks the chain across the move, and the signed head and on-chain anchor continue from it.
5. Miners start with `--external-ip` set to the server's public address and announce it on chain again (a transaction with testnet TAO). Open the miner ports (8201 to 8206) to the validator only.
6. The hourly snapshot export either moves to the server with a deploy key limited to this repository's `gh-pages` branch, or stays on the PC and reads from the server's API. Say which.

**What would be bought, if you say yes:** one instance as above (the Oracle one is free; Vultr is $15 a month and DigitalOcean $18, both billed by the hour up to the monthly price). Nothing else is needed to run it. The move itself is in [MIGRATION.md](MIGRATION.md).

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
