#!/usr/bin/env bash
# Run the testnet validator, API and miners on one machine (WSL 2 or Linux).
#   bash scripts/testnet.sh start     supervisor, which keeps the three services running
#   bash scripts/testnet.sh ensure    start it and wait up to 60 s until the supervisor and all three services run
#   bash scripts/testnet.sh status    what is running, with memory use
#   bash scripts/testnet.sh stop
#   bash scripts/testnet.sh restart [validator|miners|api]
#   bash scripts/testnet.sh sockets   open sockets per service
#   bash scripts/testnet.sh hold validator      stop it and keep it stopped, whoever asks to start it, until: release validator
# A service that keeps dying is started again after 30 s, 1, 2, 4 and then every 5 minutes.
# The netuid, settlement windows and validator hotkey come from the file the provisioning
# script writes. State lives in SQLite under ~/.wardmoth/testnet, so a restart resumes.
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
set +e                 # a supervisor must survive the failures it is there to handle
ENV_FILE="$WARDMOTH_HOME/testnet-deploy.env"
[ -f "$ENV_FILE" ] || { echo "no $ENV_FILE: run scripts/provision_testnet.sh first"; exit 1; }
source "$ENV_FILE"
NET="$WARDMOTH_HOME/testnet"
LOGS="$NET/logs"
PIDS="$NET/pids"
WALLETS="${TESTNET_WALLET_PATH:-$HOME/.bittensor/wallets}"
EXT_IP="${TESTNET_IP:-$(hostname -I | awk '{print $1}')}"
API_PORT=8001
export MALLOC_ARENA_MAX=2          # many short-lived threads otherwise hoard memory
mkdir -p "$LOGS" "$PIDS"
cd "$REPO_ROOT" || exit 1

# wallet : strategy : port. All six run in one process (subnet/miner/host.py).
ROSTER=("wardmoth-miner-1:honest:8201" "wardmoth-miner-2:spammer:8202" "wardmoth-miner-3:lazy:8203"
        "wardmoth-miner-4:leech:8204" "wardmoth-miner-5:late:8205" "wardmoth-miner-6:twin:8206")
SERVICES=(api miners validator)
declare -A MARK=([api]="uvicorn" [miners]="subnet.miner.host" [validator]="subnet.validator.main" [supervisor]="testnet.sh")

alive() {  # name: the recorded pid is running and is still that program (pids are reused after a reboot)
  local f="$PIDS/$1"
  [ -f "$f" ] && tr '\0' ' ' 2>/dev/null < "/proc/$(cat "$f")/cmdline" | grep -q -- "${MARK[$1]}"
}

launch() {  # name, command...
  local name="$1"; shift
  alive "$name" && return
  [ -f "$NET/hold-$name" ] && return        # held on purpose: see "hold"
  [ -f "$LOGS/$name.log" ] && [ "$(stat -c %s "$LOGS/$name.log")" -gt 50000000 ] && mv -f "$LOGS/$name.log" "$LOGS/$name.log.1"
  setsid nohup "$@" >> "$LOGS/$name.log" 2>&1 < /dev/null &
  echo $! > "$PIDS/$name"
  echo "$(date '+%F %T') started $name (pid $!)"
}

stop_one() {
  local i
  if alive "$1"; then
    kill "$(cat "$PIDS/$1")" 2>/dev/null
    for i in 1 2 3 4 5 6 7 8 9 10; do alive "$1" || break; sleep 1; done
    alive "$1" && kill -9 "$(cat "$PIDS/$1")" 2>/dev/null
    echo "$(date '+%F %T') stopped $1"
  fi
  rm -f "$PIDS/$1"
}

start_validator() {
  launch validator "$PY" -m subnet.validator.main --wallet-name wardmoth-validator --wallet-path "$WALLETS" \
    --endpoint test --netuid "$NETUID" --data-dir "$NET/validator" \
    --provisional-hours "$PROVISIONAL_HOURS" --final-hours "$FINAL_HOURS" \
    --stages 0,1800,7200,21600 --max-per-min 20 --update-selection young --blind-sample 0.01 --catch-up-hours 24 \
    --synthetic-per-hour 24 --artifact-port 8300 --private-catalog "$NET/validator/private_catalog.json"
}

start_api() {
  launch api env WARDMOTH_VALIDATOR_DATA="$NET/validator" "$PY" -m uvicorn api.app:app --host 127.0.0.1 --port "$API_PORT" --log-level warning
}

start_miners() {
  local entry args=()
  for entry in "${ROSTER[@]}"; do args+=(--miner "$entry"); done
  launch miners "$PY" -m subnet.miner.host "${args[@]}" --wallet-path "$WALLETS" --endpoint test --netuid "$NETUID" \
    --external-ip "$EXT_IP" --api "http://127.0.0.1:$API_PORT" --min-validator-stake 1000000000 \
    --allow-validator "$VALIDATOR_HOTKEY"
}

healthy() {  # name
  case "$1" in
    api) curl -fsm 8 "http://127.0.0.1:$API_PORT/health" > /dev/null ;;
    miners) local entry; for entry in "${ROSTER[@]}"; do curl -fsm 8 "http://$EXT_IP:${entry##*:}/health" > /dev/null || return 1; done ;;
    validator) local beat; beat=$(cat "$NET/validator/heartbeat" 2>/dev/null)       # may be read mid-write
               [ $(( $(date +%s) - ${beat:-0} )) -lt 120 ] ;;
  esac
}

keep_awake() {  # hosted on Windows through WSL: hold off idle sleep and log sleep and wake (scripts/keepawake.ps1)
  local ps=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
  [ -x "$ps" ] || return 0
  "$ps" -NoProfile -Command "Start-Process -WindowStyle Hidden powershell.exe -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"$(wslpath -w "$REPO_ROOT/scripts/keepawake.ps1")\"'" > /dev/null 2>&1 < /dev/null
}

restart_delay() {  # restarts so far: seconds to leave between starts, doubling from 30 to at most 300
  local n=$1 d
  [ "$n" -le 0 ] && { echo 0; return; }
  d=$(( 30 << (n > 4 ? 4 : n - 1) ))
  echo $(( d > 300 ? 300 : d ))
}

supervise() {
  local name round=0 now hold
  declare -A fails since restarts crashed
  echo "$(date '+%F %T') supervising netuid $NETUID on $EXT_IP"
  while true; do
    if [ $(( round++ % 20 )) -eq 0 ]; then keep_awake; fi      # every 10 minutes; a second copy exits at once
    for name in "${SERVICES[@]}"; do
      now=$(date +%s)
      [ -f "$NET/hold-$name" ] && continue
      if ! alive "$name"; then
        # no pid file: stopped on purpose, so start at once. Otherwise it died: wait longer each time.
        [ -f "$PIDS/$name" ] || [ -n "${crashed[$name]:-}" ] || restarts[$name]=0
        hold=$(( $(restart_delay "${restarts[$name]:-0}") - (now - ${since[$name]:-0}) ))
        if [ "$hold" -le 0 ]; then
          "start_$name"; since[$name]=$now; fails[$name]=0; crashed[$name]=""
          restarts[$name]=$(( ${restarts[$name]:-0} + 1 ))
        fi
      elif [ $(( now - ${since[$name]:-0} )) -gt 240 ]; then      # time to start up first
        if healthy "$name"; then
          fails[$name]=0
          [ $(( now - ${since[$name]:-0} )) -gt 600 ] && restarts[$name]=0
        else
          fails[$name]=$(( ${fails[$name]:-0} + 1 ))
        fi
        if [ "${fails[$name]}" -ge 3 ]; then
          echo "$(date '+%F %T') $name failed three health checks; restarting it"
          stop_one "$name"; crashed[$name]=1
        fi
      fi
    done
    sleep 30
  done
}

socket_counts() {  # open sockets of each service, as JSON
  local n out=""
  for n in "${SERVICES[@]}"; do
    alive "$n" && out="$out${out:+, }\"$n\": $(ls -l "/proc/$(cat "$PIDS/$n")/fd" 2>/dev/null | grep -c 'socket:')"
  done
  echo "{$out}"
}

ensure_up() {  # seconds: start the supervisor and wait until it and the three services run; start it again if it dies meanwhile
  local limit="${1:-60}" begin name missing starts=0
  begin=$(date +%s)
  while true; do
    if ! alive supervisor; then launch supervisor bash "$REPO_ROOT/scripts/testnet.sh" supervise; starts=$((starts + 1)); fi
    sleep "${ENSURE_POLL:-5}"
    missing=""
    for name in supervisor "${SERVICES[@]}"; do
      alive "$name" || [ -f "$NET/hold-$name" ] || missing="$missing $name"      # a held service is meant to be down
    done
    if [ -z "$missing" ]; then echo "up after $(( $(date +%s) - begin )) s (supervisor started $starts times)"; return 0; fi
    if [ $(( $(date +%s) - begin )) -ge "$limit" ]; then echo "FAILED after $limit s: not running:$missing"; return 1; fi
  done
}

stop_all() {
  local n
  stop_one supervisor
  for n in "${SERVICES[@]}"; do stop_one "$n"; done
}

case "${1:-status}" in
  ensure) ensure_up "${2:-60}" ;;
  start) launch supervisor bash "$REPO_ROOT/scripts/testnet.sh" supervise ;;
  supervise) echo $$ > "$PIDS/supervisor"; supervise ;;
  stop) stop_all ;;
  restart)
    if [ -n "${2:-}" ]; then   # the supervisor starts it again within 30 s: never two copies of one service
      stop_one "$2"; alive supervisor || "start_$2"
    else stop_all; launch supervisor bash "$REPO_ROOT/scripts/testnet.sh" supervise; fi ;;
  status)
    for n in supervisor "${SERVICES[@]}"; do
      if alive "$n"; then p=$(cat "$PIDS/$n"); echo "$n running (pid $p, $(( $(ps -o rss= -p "$p") / 1024 )) MB)"; else echo "$n DOWN"; fi
    done ;;
  sockets) socket_counts ;;
  hold)    # the validator only: two copies under one hotkey must never run, so a move holds it here first
    [ -n "${2:-}" ] || { echo "usage: testnet.sh hold <name>"; exit 2; }
    date -u +%FT%TZ > "$NET/hold-$2"; stop_one "$2"; echo "$2 is held: nothing starts it until: testnet.sh release $2" ;;
  release) rm -f "$NET/hold-${2:?usage: testnet.sh release <name>}"; alive supervisor && echo "$2 released: the supervisor starts it within 30 s" || { "start_$2"; } ;;
  *) echo "usage: testnet.sh start|ensure [seconds]|stop|restart [name]|status|sockets|hold <name>|release <name>"; exit 2 ;;
esac
