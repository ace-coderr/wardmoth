#!/usr/bin/env bash
# T8: honest miner vs adversary miners on the local chain, live registry traffic.
#   bash scripts/attack_experiment.sh start      chain + subnet + validator + API + miners
#   bash scripts/attack_experiment.sh miners     (re)start the miners only
#   bash scripts/attack_experiment.sh stop
#   bash scripts/attack_experiment.sh status
# Everything is real: live npm/PyPI releases, real OSV labels, real chain weights.
# Same settlement windows as the deployment (subnet/config.py): provisional scores at 12 h,
# final settlement at 7 days. EXP_PROVISIONAL_H and EXP_FINAL_H override them for a quick trial.
# Synthetic challenges run at 360 an hour (EXP_SYNTHETIC_PER_H), so their first round of 40
# closed 17 minutes after start in the measured run; a real-world round needs real advisories and can take days.
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
EXP="$WARDMOTH_HOME/experiment"
LOGS="$EXP/logs"
PIDS="$EXP/pids"
mkdir -p "$LOGS" "$PIDS"
export WARDMOTH_MINERS=7
STATE="$WARDMOTH_HOME/localnet-state.json"
EXT_IP="${EXP_IP:-$(hostname -I | awk '{print $1}')}"
window() { (cd "$REPO_ROOT" && "$PY" -c "from subnet import config as c; print(c.$1)"); }

# miner-N : strategy : port
ROSTER=("wm-miner-1:honest:8101" "wm-miner-2:spammer:8102" "wm-miner-3:lazy:8103"
        "wm-miner-4:leech:8104" "wm-miner-5:late:8105" "wm-miner-6:twin:8106" "wm-miner-7:diff:8107")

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

netuid() { "$PY" -c "import json;print(json.load(open('$STATE'))['netuid'])"; }
hotkey() { "$PY" -c "import json;print(next(n['hotkey'] for n in json.load(open('$STATE'))['neurons'] if n['role']=='$1'))"; }

start_miners() {
  local nu vhk
  nu=$(netuid); vhk=$(hotkey wm-validator)
  for entry in "${ROSTER[@]}"; do
    IFS=: read -r wname strat port <<< "$entry"
    extra=()
    [ "$strat" = "leech" ] && extra=(--strategy-arg api=http://127.0.0.1:8000 --strategy-arg victim="$(hotkey wm-miner-1)")
    if [ "$strat" = "honest" ] || [ "$strat" = "twin" ]; then
      [ -f "$REPO_ROOT/subnet/miner/data/model.json" ] || { echo "skip $wname: no trained model yet"; continue; }
    fi
    launch "$wname" "$PY" -m subnet.miner.server --wallet-name "$wname" --wallet-path "$LOCALNET_WALLET_PATH" \
      --netuid "$nu" --port "$port" --host "$EXT_IP" --external-ip "$EXT_IP" --strategy "$strat" "${extra[@]}" \
      --min-validator-stake 1000000000 --allow-validator "$vhk"
  done
}

start_api() {
  launch api env WARDMOTH_VALIDATOR_DATA="$EXP/validator" "$PY" -m uvicorn api.app:app --host 127.0.0.1 --port 8000 --log-level warning
}

start_validator() {
  launch validator "$PY" -m subnet.validator.main --wallet-name wm-validator --wallet-path "$LOCALNET_WALLET_PATH" \
    --netuid "$(netuid)" --data-dir "$EXP/validator" \
    --provisional-hours "${EXP_PROVISIONAL_H:-$(window PROVISIONAL_HOURS)}" --final-hours "${EXP_FINAL_H:-$(window FINAL_HOURS)}" --stages 0,1800,7200,21600 \
    --max-per-min 20 --update-sample 0.15 --round-min-items 200 --round-min-positives 3 --weights-every 300 --anchor-every 1800 \
    --synthetic-per-hour "${EXP_SYNTHETIC_PER_H:-360}" --artifact-port 8310
}

case "${1:-status}" in
  start)
    ensure_venv
    bash "$REPO_ROOT/scripts/localnet.sh" start
    LOCALNET_WALLET_PATH="$LOCALNET_WALLET_PATH" "$PY" "$REPO_ROOT/scripts/bootstrap_localnet.py"
    start_api
    start_validator
    start_miners
    ;;
  miners) start_miners ;;
  validator) stop_one validator; start_validator ;;
  api) stop_one api; start_api ;;
  stop)
    for f in "$PIDS"/*; do [ -e "$f" ] && stop_one "$(basename "$f")"; done
    ;;
  status)
    for f in "$PIDS"/*; do
      [ -e "$f" ] || continue
      n=$(basename "$f"); p=$(cat "$f")
      if kill -0 "$p" 2>/dev/null; then echo "$n running (pid $p)"; else echo "$n DEAD"; fi
    done
    ;;
esac
