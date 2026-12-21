# Try Wardmoth on your own machine

One Docker image, two modes. You need no wallet, no TAO, no account and none of our hardware.

| | Replay (default) | Local chain |
| --- | --- | --- |
| What it does | Unpacks a recording of our testnet run, audits it, and serves the dashboard and API on it | Starts a throwaway Bittensor chain, makes wallets inside the container, registers a subnet, and runs the validator, six miners, the API and the dashboard on it |
| Network needed | none once the image is on your machine | none once both images are on your machine; the live npm feed only if you switch it on |
| Time | about 10 seconds once the image is on your machine, the audit included (7 s in CI) | 2 to 3 minutes (2 minutes in CI, 3 minutes 12 seconds on our laptop) to a running subnet; first closed round after about 5 minutes and first weights after about 7 (CI) |
| Memory | under 1 GB | about 3 GB |
| Command | `docker compose up` | `docker compose -f docker-compose.chain.yml up` |

## Prerequisites

- Docker Desktop (Mac, Windows) or Docker Engine (Linux) with Compose v2. Check with `docker compose version`.
- Intel/AMD or Apple silicon: the image is built for `linux/amd64` and `linux/arm64`, so an M-series Mac runs it natively.
- Port 8000 free on your machine (change it with `WARDMOTH_PORT=8080`).
- Disk: the image is about 140 MB to download (506 MB unpacked); local chain mode also pulls the official `subtensor-localnet` image (about 300 MB).
- Nothing else. You do not need Python, Rust or a Bittensor install.

## Mode 1: replay

```bash
git clone https://github.com/ace-coderr/wardmoth.git && cd wardmoth
docker compose up
```

That pulls `ghcr.io/ace-coderr/wardmoth:latest`. To build the image from the clone instead (a few minutes the first time, mostly installing the Python packages):

```bash
docker compose up --build
```

Or without cloning anything:

```bash
docker run --rm -p 127.0.0.1:8000:8000 ghcr.io/ace-coderr/wardmoth:latest
```

### What you should see

Three steps, then a line saying it is ready. The container does not serve anything until the audit has passed.

```
== 1/3 the recorded run: hash chain, every miner signature, every round, both settlement stages
sealed labels: 181 committed, 180 revealed (91 malicious), 0 synthetic challenges voided
...
round 4 (synthetic): sealed labels
  provisional 40 challenges, 19 malicious releases, 0 challenges dropped as issued after the label

OK: all checks hold

== 2/3 verify_ledger against the API (hashes, miner signatures, the validator's signed head)
hash chain: 200 published entries recomputed (from #24445 to #24644), 164 miner signatures good
signed head: #24644 signed by validator 5GNuX54zaoqwmShLWwbKNX8NVADFaNavmiGzjt8JCQQV7K1e
on chain: not checked (--no-chain)
ledger verified

== 3/3 ready
Dashboard:  http://localhost:8000/
```

Open **http://localhost:8000/**. Every page reads the API in the container, not our website:

- **Start here** and **Miner Board**: the four recorded rounds and each miner's score.
- **Live Feed**: the recorded releases and challenges (the "live" label is the dashboard's, the data is the recording).
- **Ledger**: press *Verify*; your browser recomputes the hash chain itself.
- **Network**: the chain data as it was recorded.
- `http://localhost:8000/docs`: the API, with every endpoint tried from the page.

### Run the checks yourself

```bash
docker compose run --rm replay audit      # the audit and the ledger check again, then exit (0 = passed)
docker compose run --rm replay tamper     # change one number in one recorded answer; the audit must fail
docker compose run --rm replay test       # the unit tests (216 pass; one needs a tool the image does not carry and is skipped)
docker compose exec replay python -m scripts.verify_ledger --api http://127.0.0.1:8000 --no-chain
docker compose exec replay python -m scripts.audit_rounds --as-of-last-entry --data-dir /data/validator
```

`audit_rounds` is the ledger audit. For every closed round it checks that no counted challenge was issued at or after its label, that stored scores reproduce from the stored labels and answers, that every counted answer matches its ledger entry and carries its miner's signature, that every sealed label was committed before its challenge and revealed after the deadline, and that the ledger's hash chain is intact end to end. It exits non-zero on any mismatch. `verify_ledger` is the check anyone can run against a public snapshot; here it runs against the container's API and also verifies the validator's signature on the ledger head.

`tamper` changes a single evidence weight by one millionth in answer #590 on a copy and shows `ledger chain: entry hash mismatch (entry was altered) at seq 590`.

### What the recording is

A cut of our own testnet run (netuid 705), from the start of the ledger to the validator's signed head at entry **#24644**, on 13 December 2026 at 23:27 UTC, 14 hours after the ledger began: 24,645 ledger entries, 4 closed rounds, 1,806 releases (1,626 real, 180 synthetic), 4,762 challenges and 18,744 signed answers. It is cut exactly at a head the validator itself signed and published, so that signature still verifies and nothing in the recording was signed again.

What is in it and what is not, plainly:

- **All four rounds are synthetic rounds.** No real-world round had closed that early: a real round needs real advisories, and none of the 1,010 npm and 616 PyPI releases in the recording had been named malicious by then. The real-world releases are in it, challenged and answered, but no real-world score is.
- **Provisional only.** Nothing in it is settled for good: day-7 settlement had not happened.
- **The detector in it is the first one**, as it was then. Later rounds, later detectors and the gate are in the live dashboard and [ATTACKS.md](ATTACKS.md), not here.
- **Left out on purpose:** sealed labels that were not yet revealed at the cut, the seed that draws the validator's future synthetic challenges, the names of the private templates, downloaded packages, logs and wallet files. The audit still passes without them, and `docker compose run --rm replay test` checks that none is shipped.
- **Not checked offline:** the on-chain commitment (it needs the test chain). Run `python -m scripts.verify_ledger` on a machine with internet to check the validator's commitment against the chain.

### Re-cut the recording

One command cuts, checks and writes it (the details are in [scripts/cut_recording.py](../scripts/cut_recording.py)):

```bash
python -m scripts.cut_recording --data-dir ~/.wardmoth/testnet/validator
```

It takes the newest ledger head the validator signed (or `--head FILE_OR_HTTPS_ADDRESS`, e.g. a published snapshot's `ledger.json`), checks that the head's signature is the validator's and that the ledger has that entry with that hash, cuts the run exactly there, withholds public IP addresses from the network record, runs the full audit on the cut and **refuses to write anything if it fails**, then writes `recorded/recording.tar.xz` and `recorded/recording.json` (what it holds, with checksums). The image, the tamper demo and the tests read those two files, so a new cut needs no other change. `--verify` cuts again and says whether the recording on disk says what this data says. Rounds that were settled for good before the head stay settled in the cut.

Cost of a cut on the testnet's own data: the recording of the first 14 hours is 5 MB and cuts in 80 seconds; the whole 108 hours to 17 December is 34 MB and takes about 8 minutes (almost all of it the signature audit). Cutting later and longer makes the image bigger by about that much: keep the download under 200 MB by cutting a window, or the head you want, rather than the newest.

## Mode 2: a throwaway local chain

```bash
docker compose -f docker-compose.chain.yml up
```

Wait for `running: netuid ..., one validator, six miners`. Then open **http://localhost:8000/**.

What happens, in order:

1. The official `subtensor-localnet` image starts a one-node chain with 0.25-second blocks. It is new every time.
2. The Wardmoth container makes seven wallets (owner, validator, six miners) inside itself, with no password. They are never written outside the container and never leave it. `docker compose -f docker-compose.chain.yml down -v` deletes them.
3. It funds them from the chain's public development account, registers a subnet, registers the validator and the miners, and stakes the validator. `shielded inner call expired, retry` lines are normal on a chain this fast.
4. The validator, six miners (honest, spammer, lazy, copier, late, twin), the API and the dashboard start.

**With the live feed off (the default) nothing is read from the internet, and rounds still close.** The validator runs with `--offline --demo`: no registry feed, no advisory sync, and its challenges come from a demo corpus that is built into the image (`subnet/synthetic/demo.py`). The corpus is made of nothing from the outside:

- the packages are small libraries written for the demo (nothing from any third-party package, nothing fetched);
- every challenge splices three of them, refactors them, and adds one of 16 **demo templates**: 8 inert payload shapes (a key read, an environment dump, a wallet-file scan, a base64 `new Function`, a cron persistence line, a clipboard read, a DNS beacon, a shell stager) and 8 benign shapes (notes, a dependency, a banner, a health check, ...). The demo templates are their own public set (ids start with `demo-`); they are not the live catalog and not any private one;
- every payload is static text. Each script file starts with a deliberate syntax error, every install script is disabled, the package is `private` and installable on no platform, and every host is a reserved name (`*.invalid`) or a documentation address. The miners only read the files; nothing is installed, imported or run;
- labels are sealed exactly as on the testnet: the validator commits to each label in the ledger before it asks, and reveals it after the deadline.

Rounds are small so they close quickly: a round closes once it holds **24 challenges with at least 8 malicious** (the testnet's synthetic rounds need 40 and 10; in CI they held 29 to 30), with a 15-second answer window, a challenge every 2 seconds and a round closed at most once a minute. The scoring rules are the testnet's own, including the rule that a miner earns weight only after three scored rounds.

### What you should see

Run, in a second terminal while it starts:

```bash
docker compose -f docker-compose.chain.yml exec stack python docker/first_round.py
```

It waits for the first closed round and the first weights, then prints a timeline and each miner's score. **Timeline on a 2-vCPU CI runner, seconds after the container started** (a fresh chain each time; the last two runs differed by under a minute):

| Step | Seconds | Minutes |
|---|---|---|
| Subnet registered, validator and six miners starting | 128 | 2:08 |
| First challenge asked | 191 | 3:11 |
| **First round closed** (29 challenges, 14 malicious) | **280** | **4:40** |
| Second and third rounds closed (one a minute) | 340, 400 | |
| **Weights on the chain** (a miner earns nothing before its third scored round) | **411** | **6:51** |

The honest miner's score in round 1 was 0.70; the others were between 0 and -3. The weights were the owner 0.700 (the burn share) and `wm-miner-1` 0.300. A laptop with more cores is faster, one with less is slower.

In the dashboard:

- **Miner Board**: the honest miner (`wm-miner-1`) clearly first. The spammer, the copier, the lazy miner and the late one are at or below zero, because the round pays only for being right before the label is known.
- **Weights**: `docker compose -f docker-compose.chain.yml exec stack grep "weights set" /data/logs/validator.log` shows what the validator wrote to the chain: the owner's burn share and the rest to the miners that earned it, the honest one first.
- **Live Feed**: the demo challenges as they are asked.
- **Ledger** (press *Verify*): every commit, challenge, answer, reveal and round, hash-chained, checked in your browser.

The static detector catches about 6 in 10 of the demo's malicious shapes and flags none of the benign ones (measured offline on 60 packages), so the honest miner does not score 1.0: it misses the shapes it was not trained on, and the board says so. Everything above runs with no internet; `grep -c "osv\|npmjs" /data/logs/validator.log` is 0 in CI.

Switch the corpus off with `WARDMOTH_DEMO=0` (the subnet then stays idle, as in the first version of this guide). To read the demo packages yourself: `docker compose -f docker-compose.chain.yml exec stack ls /data/validator/artifacts`.

### Turn the live npm feed on

```bash
WARDMOTH_LIVE_FEED=1 docker compose -f docker-compose.chain.yml up
```

Now the validator reads the public npm changes feed and registry, and draws synthetic challenges from real packages (one an hour per `WARDMOTH_SYNTHETIC_PER_HOUR`, default 60). It only downloads packages and analyses them statically, in an unpacked temporary folder; nothing from a package is installed, imported or run. Budget: **1 GB a day on by default** (`WARDMOTH_DAILY_MB`); the validator slows down at 85% and stops reading at 100%, and says so in `/data/logs/validator.log`. Measured on the testnet validator (synthetic challenges at 24 an hour, not the default 60, which costs more and was not measured): 551 MB per 24 hours of uptime, 55% of that budget (17 December 13:00 to 20 December 23:47 UTC, 24.25 hours up; shorter windows ran higher). Details in [DATA_USE.md](DATA_USE.md).

Challenges start within a minute. The first synthetic round (40 challenges) closes in about 40 minutes at 60 an hour. Real-world rounds need real advisories and take days, as on the testnet. With the live feed on, the demo corpus is not used.

```bash
docker compose -f docker-compose.chain.yml logs -f stack
docker compose -f docker-compose.chain.yml exec stack tail -f /data/logs/validator.log
curl -s localhost:8000/v1/rounds
docker compose -f docker-compose.chain.yml exec stack python -m scripts.audit_rounds --data-dir /data/validator
```

## Common errors

| You see | Cause and fix |
| --- | --- |
| `Cannot connect to the Docker daemon` | Docker Desktop is not running. Start it. |
| `unauthorized` or `denied` pulling `ghcr.io/ace-coderr/wardmoth` | The package is private or not yet published. Build it instead: `docker compose up --build`. |
| `port is already allocated` / `address already in use` | Something uses 8000. Run with `WARDMOTH_PORT=8080 docker compose up` and open `localhost:8080`. |
| `exec format error` | An image for the other CPU type. Do not set `--platform`; Docker picks the right one. |
| The dashboard shows "Could not read the snapshot" | You opened the files from disk. Open `http://localhost:8000/` instead. |
| Replay exits with `VIOLATIONS:` | The recording was changed or damaged. `git pull` and `docker compose up --build`; if it still fails, that is a finding: please open an issue. |
| Chain mode: `the chain did not start producing blocks` | The chain image is slow to start on a busy machine; run `docker compose -f docker-compose.chain.yml up` again. On an Apple-silicon Mac the first start can take a few minutes. |
| Chain mode: `shield key not ready` or `shielded inner call expired` | Normal. The bootstrap retries. |
| Chain mode stops with `a service stopped` | Read the lines printed under it; they are the last lines of each log. Give Docker at least 4 GB of memory (Docker Desktop, Settings, Resources). |
| Everything is slow under Docker Desktop on Windows | Keep the clone on the WSL filesystem, not on `C:`. |

## What is in the image, and what is not

- The repository at the commit it was built from, the Python packages in `requirements.txt`, and the recording above.
- No wallet, key, mnemonic, `.env` file, database, log, private template or personal path. CI checks this on every build (`docker/check_image.sh`), and it fails the build if it finds one.
- It runs as an unprivileged user. Ports are bound to `127.0.0.1` only.
- Packages are only ever analysed statically: unpacked into a temporary folder with size, file-count and path limits, and never installed, imported or executed.
- Everything is MIT-licensed, like the rest of the repository.

To stop and clean up: `docker compose down` (replay) or `docker compose -f docker-compose.chain.yml down -v` (chain).
