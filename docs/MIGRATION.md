# Moving the validator to a server: runbook and dry run

Nothing has been bought or moved. This is the plan for the day a server exists ([DEPLOY.md](DEPLOY.md#plan-an-always-on-server-nothing-bought) has the sizes and prices). Three rules decide every step:

1. **One validator under the hotkey, ever.** A second copy would write a different entry under the same number and break the ledger's hash chain. The laptop's validator is stopped *and held* before anything is copied, and stays held.
2. **The subnet owner's wallet (`wardmoth-owner`) and every `coldkey` file stay on the PC.** Only the validator's and the six miners' `hotkeys/default` and `coldkeypub.txt` move, testnet only, over SSH, never printed. If a step turns out to need a coldkey, it stops there and you decide.
3. **The ledger head is recorded before and checked after.** The first entry the server writes must carry the old head's hash as its previous hash.

## A. Dry run (before the day; nothing here starts a validator under the real hotkey)

- [ ] **A1. Server up.** Ubuntu 24.04 (Python 3.12), 1 vCPU and 2 GB is enough (measured in [DEPLOY.md](DEPLOY.md#plan-an-always-on-server-nothing-bought): about 30% of memory free in the worst case), with 2 GB of swap; on Oracle's free shape, 2 OCPUs and 3 GB (its idle rule). 10 GB free. TCP 8201 to 8206 open to the internet (miners; on Oracle both the security list and the image's own firewall), 8001 closed (the API stays on localhost). `TESTNET_IP` will be the server's *public* address: on Oracle and similar the machine only sees a private one.
- [ ] **A2. Test suite first, before anything else, especially on ARM.**
  `git clone https://github.com/ace-coderr/wardmoth && cd wardmoth && python3 -m venv ~/.venvs/wardmoth && ~/.venvs/wardmoth/bin/pip install -r requirements.txt -e . && ~/.venvs/wardmoth/bin/python -m pytest -q`
  Expected: all pass (210 on 17 December, about two minutes on the laptop). A failure on ARM ends the dry run: record it, do not work around it. On a 2 GB machine run it with the services stopped: the two together are the 1.4 GB case.
- [ ] **A3. A consistent copy of the data, taken while everything runs.** SQLite's backup call, not `cp` (the files are in WAL mode):
  ```python
  import sqlite3, os
  src, dst = os.path.expanduser("~/.wardmoth/testnet/validator"), os.path.expanduser("~/move/validator")
  os.makedirs(dst, exist_ok=True)
  for name in ("ledger.sqlite", "validator.sqlite", "advisories.sqlite"):
      a = sqlite3.connect(f"file:{src}/{name}?mode=ro", uri=True); b = sqlite3.connect(f"{dst}/{name}")
      with b: a.backup(b)
  ```
  plus `private_catalog.json` and, if present, `requests.sqlite`. Rehearsed on the laptop on 17 December with the validator stopped: 150 MB ledger, 82 MB validator database, 156 kB advisories; the copy's head read back, `audit_rounds` said "OK: all checks hold", and a scratch API on the copy passed `verify_ledger --no-chain` ("278 published entries recomputed, 212 miner signatures good, ledger verified").
- [ ] **A4. The same three checks on the server, on the copy:** `python -m scripts.audit_rounds --data-dir ~/move/validator`; `WARDMOTH_VALIDATOR_DATA=~/move/validator uvicorn api.app:app --port 8011` then `python -m scripts.verify_ledger --api http://127.0.0.1:8011 --no-chain`; head read with `Ledger(...).head()`. Time the `scp` of the copy (about 250 MB): that is most of the downtime.
- [ ] **A5. Ports.** Run `python3 -m http.server 8201` (and 8202 to 8206 in turn) on the server and fetch each from the PC. Stop them.
- [ ] **A6. Optional start-up rehearsal:** on the copy, with a throwaway hotkey made through the Python API (no password, never funded, deleted afterwards), start the validator for ten minutes and read the log. It may refuse to run unregistered; if it does, write that down and skip. The copy is deleted afterwards.
- [ ] **A7. Decide where the hourly snapshot is published from** (step 9) and **write down the rollback** (below).

## B. Cutover (about 30 minutes of downtime, which the uptime record shows as it should)

1. **Hold, on the PC:** `bash scripts/testnet.sh hold validator`, then the same for `miners` and `api`. A held service is never started by the supervisor or by `autostart.ps1`; `bash scripts/testnet.sh release <name>` undoes it.
2. **Record the head:** `Ledger("~/.wardmoth/testnet/validator/ledger.sqlite").head()` gives (number, hash); write both down, with `sha256sum ledger.sqlite` of the copy in step 3.
3. **Copy** as in A3, `tar` it, `scp` it to the server, and compare the SHA-256 and the head there. They must be identical.
4. **Move the keys** (`wardmoth-validator`, `wardmoth-miner-1` to `-6`): `hotkeys/default` and `coldkeypub.txt` into the same paths under `~/.bittensor/wallets/` on the server, directories mode 700, files mode 600, with `scp`. Do not print them. Copy `~/.wardmoth/testnet-deploy.env` (netuid, hours, validator hotkey; no secrets) to the server's `~/.wardmoth/`.
5. **Check on the server:** `audit_rounds` on the data directory in place; head equals the one written down.
6. **Start:** `export TESTNET_IP=<public address>` in the shell profile, then `bash scripts/testnet.sh start`. Within five minutes: `testnet.sh status` shows all three running; `curl http://127.0.0.1:8001/health`; `python -m scripts.verify_ledger --api http://127.0.0.1:8001` (with the on-chain check) passes across the join; the Network page lists the six miners at the new address. The first start also reads whatever the move skipped (the catch-up), which is the catch-up doing its job.
7. **Compare the head:** the first new entry's previous hash is the recorded hash, and numbers continue from the recorded one (no gap, no repeat).
8. **Leave the PC held.** Its services stay stopped; `autostart.ps1` keeps running only for the publisher.
9. **Snapshot publisher:** either (a) it stays on the PC and reads the server through a tunnel, `ssh -N -L 8001:127.0.0.1:8001 <server>`, which needs no GitHub credential on the server but depends on the PC being on; or (b) it moves to the server with a GitHub deploy key. A deploy key has write access to the whole repository, not to `gh-pages` alone. Say which.

**Rollback.** Before step 6, nothing has changed on chain: `testnet.sh release validator` (and `miners`, `api`) on the PC and delete the server's copy. After the server has written entries, the PC's copy is behind: do not release it. Copy the server's directory back the same way (steps 1 to 5 reversed) and hold the server's validator first.

**Afterwards.** Watch `/v1/uptime` for a day: it should show the validator up, the one gap being the move. Delete the copy on the PC once a day has passed with the head still continuing.
