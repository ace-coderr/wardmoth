#!/usr/bin/env bash
# Run the testnet validator, API and miners from this machine (WSL 2 or Linux).
#   bash scripts/testnet.sh start|stop|status|validator|miners|api
# The netuid, settlement windows and validator hotkey come from the file the provisioning
# script writes. The same miner roster as the localnet experiment: one honest miner and
# five adversaries.
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
ENV_FILE="$WARDMOTH_HOME/testnet-deploy.env"
[ -f "$ENV_FILE" ] || { echo "no $ENV_FILE: run scripts/provision_testnet.sh first"; exit 1; }
source "$ENV_FILE"
NET="$WARDMOTH_HOME/testnet"
LOGS="$NET/logs"
PIDS="$NET/pids"
WALLETS="${TESTNET_WALLET_PATH:-$HOME/.bittensor/wallets}"
EXT_IP="${TESTNET_IP:-$(hostname -I | awk '{print $1}')}"
API_PORT=8001
mkdir -p "$LOGS" "$PIDS"
cd "$REPO_ROOT"

# wallet : strategy : port
ROSTER=("wardmoth-miner-1:honest:8201" "wardmoth-miner-2:spammer:8202" "wardmoth-miner-3:lazy:8203"
        "wardmoth-miner-4:leech:8204" "wardmoth-miner-5:late:8205" "wardmoth-miner-6:twin:8206")

launch() {  # name, command...
  local name="$1"; shift
  if [ -f "$PIDS/$name" ] && kill -0 "$(cat "$PIDS/$name")" 2>/dev/null; then
    echo "$name already running (pid $(cat "$PIDS/$name"))"; return
  fi
  setsid nohup "$@" >> "$LOGS/$name.log" 2>&1 < /dev/null &
  echo $! > "$PIDS/$name"
  echo "started $name (pid $!)"
}

stop_one() {
  local f="$PIDS/$1"
  [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null && echo "stopped $1"
  rm -f "$f"
}

hotkey() {
  "$PY" -c "import sys;from bittensor.wallet import Wallet;print(Wallet(name=sys.argv[1],path=sys.argv[2]).hotkey.ss58_address)" "$1" "$WALLETS"
}

start_validator() {
  launch validator "$PY" -m subnet.validator.main --wallet-name wardmoth-validator --wallet-path "$WALLETS" \
    --endpoint test --netuid "$NETUID" --data-dir "$NET/validator" \
    --provisional-hours "$PROVISIONAL_HOURS" --final-hours "$FINAL_HOURS" \
    --stages 0,1800,7200,21600 --max-per-min 20 --update-sample 0.05
}

start_api() {
  launch api env WARDMOTH_VALIDATOR_DATA="$NET/validator" "$PY" -m uvicorn api.app:app --host 127.0.0.1 --port "$API_PORT" --log-level warning
}

start_miners() {
  local entry wname strat port
  for entry in "${ROSTER[@]}"; do
    IFS=: read -r wname strat port <<< "$entry"
    extra=()
    [ "$strat" = "leech" ] && extra=(--strategy-arg api=http://127.0.0.1:$API_PORT --strategy-arg victim="$(hotkey wardmoth-miner-1)")
    launch "$wname" "$PY" -m subnet.miner.server --wallet-name "$wname" --wallet-path "$WALLETS" \
      --endpoint test --netuid "$NETUID" --port "$port" --host "$EXT_IP" --external-ip "$EXT_IP" --strategy "$strat" "${extra[@]}" \
      --min-validator-stake 1000000000 --allow-validator "$VALIDATOR_HOTKEY"
    sleep 15   # each new miner publishes its axon on chain: be gentle with the public endpoint
  done
}

case "${1:-status}" in
  start) start_api; start_miners; start_validator ;;
  validator) stop_one validator; start_validator ;;
  api) stop_one api; start_api ;;
  miners) start_miners ;;
  stop) for f in "$PIDS"/*; do [ -e "$f" ] && stop_one "$(basename "$f")"; done ;;
  status)
    for f in "$PIDS"/*; do
      [ -e "$f" ] || continue
      n=$(basename "$f"); p=$(cat "$f")
      if kill -0 "$p" 2>/dev/null; then echo "$n running (pid $p)"; else echo "$n DEAD"; fi
    done
    ;;
esac
