#!/usr/bin/env bash
# Entry point of the Wardmoth image.
#
#   replay   (default) audit the recorded run, then serve the dashboard and API on port 8000
#   audit    the same audit and ledger check, then exit with their result
#   chain    a throwaway local chain: wallets made here, subnet, validator, six miners, API, dashboard
#   tamper   change one number in one recorded answer and show that the audit notices
#   test     the unit tests
#   shell    a shell
#
# Nothing is read from the internet unless WARDMOTH_LIVE_FEED=1 is set in chain mode.
set -euo pipefail

APP="${WARDMOTH_APP:-/app}"
DATA="${WARDMOTH_DATA:-/data}"
PORT="${WARDMOTH_INTERNAL_PORT:-8000}"
RUN="${DATA}/validator"
ARCHIVE="$APP/recorded/recording.tar.xz"          # cut by scripts/cut_recording.py, described in recorded/recording.json
cd "$APP"

say() { printf '\n== %s\n' "$*"; }

extract() {
  rm -rf "$RUN"
  mkdir -p "$DATA"
  python - "$ARCHIVE" "$DATA" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1]) as tar:
    tar.extractall(sys.argv[2], filter="data")      # refuses absolute paths, links out of the folder and device files
PY
}

wait_for() {  # url, seconds
  local i
  for i in $(seq 1 "$2"); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 1; done
  echo "nothing answered at $1 after $2 s" >&2
  return 1
}

serve() {  # host
  WARDMOTH_VALIDATOR_DATA="$RUN" python -m scripts.serve_local --host "$1" --port "$PORT" &
  SERVER=$!
  wait_for "http://127.0.0.1:$PORT/health" 60
}

check_recorded() {
  say "1/3 the recorded run: hash chain, every miner signature, every round, both settlement stages"
  python -m scripts.audit_rounds --as-of-last-entry --data-dir "$RUN"
}

check_ledger() {
  say "2/3 verify_ledger against the API (hashes, miner signatures, the validator's signed head)"
  python -m scripts.verify_ledger --api "http://127.0.0.1:$PORT" --no-chain
}

replay() {
  extract
  check_recorded
  serve 0.0.0.0
  check_ledger
  say "3/3 ready"
  echo "Dashboard:  http://localhost:8000/   (the port you mapped, if different)"
  echo "API docs:   http://localhost:8000/docs"
  python - "$APP/recorded/recording.json" <<'PY'
import json, sys
i = json.load(open(sys.argv[1]))
print(f"Replaying the recording of testnet netuid {i['netuid']}, ledger entries 0 to {i['last_ledger_entry']} ({i['ledger_began']} to {i['cut_at']}). Nothing is running live.")
PY
  wait "$SERVER"
}

audit() {
  extract
  check_recorded
  serve 127.0.0.1
  check_ledger
  kill "$SERVER" 2>/dev/null || true
  say "audit passed"
}

chain() {
  local endpoint="${LOCALNET_ENDPOINT:-ws://chain:9944}"
  local host="${endpoint#ws://}"; host="${host%%:*}"
  export WARDMOTH_HOME="$DATA" LOCALNET_ENDPOINT="$endpoint" LOCALNET_HOSTS="$host"
  export LOCALNET_WALLET_PATH="$DATA/wallets/localnet" WARDMOTH_MINERS=6
  rm -rf "$DATA/wallets" "$DATA/localnet-state.json" "$RUN"       # the chain is new every time, so are the wallets
  mkdir -p "$DATA"
  date +%s > "$DATA/started-at"                                    # docker/first_round.py measures from here
  say "waiting for the local chain at $endpoint"
  python - "$endpoint" <<'PY'
import json, sys, time, urllib.request
url = sys.argv[1].replace("ws://", "http://", 1)
body = json.dumps({"id": 1, "jsonrpc": "2.0", "method": "chain_getHeader", "params": []}).encode()
for _ in range(240):
    try:
        req = urllib.request.Request(url, data=body, headers={"content-type": "application/json"})
        number = json.load(urllib.request.urlopen(req, timeout=3))["result"]["number"]
        if int(number, 16) > 0:
            print("chain is producing blocks, at", int(number, 16)); break
    except Exception:
        pass
    time.sleep(1)
else:
    raise SystemExit("the chain did not start producing blocks")
PY
  say "making throwaway wallets (no password, kept only inside this container) and registering the subnet"
  # safe to run again: what already exists is reused, so a busy machine only costs time
  local attempt
  for attempt in 1 2 3; do
    if python scripts/bootstrap_localnet.py; then break; fi
    [ "$attempt" = 3 ] && exit 1
    say "setting up the subnet failed; trying again in $((attempt * 20)) s"
    sleep $((attempt * 20))
  done

  local netuid vhk ip
  netuid=$(python -c "import json;print(json.load(open('$DATA/localnet-state.json'))['netuid'])")
  vhk=$(python -c "import json;print(next(n['hotkey'] for n in json.load(open('$DATA/localnet-state.json'))['neurons'] if n['role']=='wm-validator'))")
  ip=$(hostname -i | awk '{print $1}')
  mkdir -p "$RUN" "$DATA/logs"

  local feed=(--offline)
  if [ "${WARDMOTH_LIVE_FEED:-0}" = "1" ]; then
    say "LIVE FEED ON: reading npm and the OSV advisories from the internet, at most ${WARDMOTH_DAILY_MB:-1000} MB a day"
    feed=(--ecosystems npm --update-selection young --blind-sample 0.01 --catch-up-hours 0
          --synthetic-per-hour "${WARDMOTH_SYNTHETIC_PER_HOUR:-60}" --daily-mb "${WARDMOTH_DAILY_MB:-1000}"
          --max-per-min 20 --artifact-port 8300)
  elif [ "${WARDMOTH_DEMO:-1}" = "1" ]; then
    # no internet: the challenges are made from the bundled demo corpus (subnet/synthetic/demo.py). Rounds are small and fast
    say "live feed off: nothing is read from the internet; the challenges come from the bundled demo corpus"
    feed=(--offline --demo --synthetic-per-hour "${WARDMOTH_DEMO_PER_HOUR:-1800}" --max-per-min 30 --window-s 15 --stages 0 --weights-every 30
          --synthetic-round-items "${WARDMOTH_DEMO_ROUND_ITEMS:-24}" --synthetic-round-positives "${WARDMOTH_DEMO_ROUND_POSITIVES:-8}"
          --artifact-port 8300)
  else
    say "live feed off, demo corpus off: nothing is read from the internet and no challenge is made (WARDMOTH_DEMO=1 turns the corpus on)"
  fi

  WARDMOTH_VALIDATOR_DATA="$RUN" python -m scripts.serve_local --host 0.0.0.0 --port "$PORT" > "$DATA/logs/api.log" 2>&1 &
  python -m subnet.validator.main --wallet-name wm-validator --wallet-path "$LOCALNET_WALLET_PATH" \
    --endpoint "$endpoint" --netuid "$netuid" --data-dir "$RUN" --stages 0,1800,7200,21600 \
    --weights-every 300 --anchor-every 1800 "${feed[@]}" > "$DATA/logs/validator.log" 2>&1 &
  python -m subnet.miner.host --wallet-path "$LOCALNET_WALLET_PATH" --endpoint "$endpoint" --netuid "$netuid" \
    --external-ip "$ip" --api "http://127.0.0.1:$PORT" --min-validator-stake 1000000000 --allow-validator "$vhk" \
    --miner wm-miner-1:honest:8101 --miner wm-miner-2:spammer:8102 --miner wm-miner-3:lazy:8103 \
    --miner wm-miner-4:leech:8104 --miner wm-miner-5:late:8105 --miner wm-miner-6:twin:8106 \
    > "$DATA/logs/miners.log" 2>&1 &
  wait_for "http://127.0.0.1:$PORT/health" 90 || true
  say "running: netuid $netuid, one validator, six miners"
  echo "Dashboard:  http://localhost:8000/   (Network and Miner Board show the chain)"
  [ "${WARDMOTH_DEMO:-1}" = "1" ] && [ "${WARDMOTH_LIVE_FEED:-0}" != "1" ] && echo "First rounds: a few minutes (the third closed round is the first to earn weight); to watch for it:  docker compose -f docker-compose.chain.yml exec stack python docker/first_round.py"
  echo "Logs:       docker compose -f docker-compose.chain.yml logs stack      or      docker compose -f docker-compose.chain.yml exec stack tail -f /data/logs/validator.log"
  trap 'kill $(jobs -p) 2>/dev/null' TERM INT
  wait -n || true
  echo "a service stopped; see /data/logs" >&2
  tail -n 20 "$DATA"/logs/*.log >&2 || true
  exit 1
}

case "${1:-replay}" in
  replay) replay ;;
  audit) audit ;;
  chain) chain ;;
  tamper) exec python docker/tamper.py ;;
  test) exec python -m pytest -q -p no:cacheprovider tests ;;
  shell) exec bash ;;
  *) echo "usage: replay | audit | chain | tamper | test | shell" >&2; exit 2 ;;
esac
