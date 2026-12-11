#!/usr/bin/env bash
# Start, stop or check the local subtensor chain.
#
#   scripts/localnet.sh start [--slow]   fast 0.25 s blocks by default, --slow = real 12 s blocks
#   scripts/localnet.sh stop
#   scripts/localnet.sh status
#
# Uses Docker with the official image when Docker is available. Without Docker
# it unpacks the same official image (scripts/fetch_localnet_image.py) and runs
# the image's own start script and prebuilt node binaries directly.
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

CMD="${1:-status}"
FAST="True"
[ "${2:-}" = "--slow" ] && FAST="False"
IMAGE="ghcr.io/raofoundation/subtensor-localnet:$LOCALNET_TAG"
IMAGE_DIR="$WARDMOTH_HOME/localnet-image"
PIDFILE="$WARDMOTH_HOME/localnet.pid"
NODE_PIDS="$WARDMOTH_HOME/localnet-nodes.pids"
LOG="$WARDMOTH_LOGS/localnet.log"

healthy() {
  curl --fail --silent --max-time 2 -H 'content-type: application/json' \
    --data '{"id":1,"jsonrpc":"2.0","method":"chain_getHeader","params":[]}' \
    http://127.0.0.1:9944 2>/dev/null | grep -Eq '"number":"0x[0-9a-fA-F]*[1-9a-fA-F][0-9a-fA-F]*"'
}

wait_healthy() {
  for _ in $(seq 1 120); do
    if healthy; then echo "localnet is producing blocks on ws://127.0.0.1:9944"; return 0; fi
    sleep 1
  done
  echo "localnet did not become healthy; see $LOG" >&2
  return 1
}

start() {
  if healthy; then echo "localnet already running"; return 0; fi
  if command -v docker >/dev/null 2>&1; then
    docker pull "$IMAGE"
    docker run -d --rm --name wardmoth_localnet -p 9944:9944 -p 9945:9945 "$IMAGE" "$FAST"
    echo "docker" > "$PIDFILE"
  else
    ensure_venv
    "$PY" "$REPO_ROOT/scripts/fetch_localnet_image.py" "$IMAGE_DIR" "$LOCALNET_TAG"
    ROOTFS="$IMAGE_DIR/rootfs"
    chmod +x "$ROOTFS/scripts/localnet.sh" "$ROOTFS"/target/*/release/node-subtensor
    # The image's script writes chain state under /tmp/{one,two,three}.
    BUILD_BINARY=0 LOCALNET_PID_FILE="$NODE_PIDS" \
      setsid nohup "$ROOTFS/scripts/localnet.sh" "$FAST" >"$LOG" 2>&1 < /dev/null &
    echo $! > "$PIDFILE"
  fi
  wait_healthy
}

stop() {
  if [ -f "$PIDFILE" ] && [ "$(cat "$PIDFILE")" = "docker" ]; then
    docker stop wardmoth_localnet || true
  elif [ -f "$PIDFILE" ]; then
    pid="$(cat "$PIDFILE")"
    if kill -0 "$pid" 2>/dev/null && ps -p "$pid" -o args= | grep -q localnet.sh; then
      kill -TERM "$pid"
      for _ in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    fi
  fi
  rm -f "$PIDFILE"
  echo "localnet stopped"
}

case "$CMD" in
  start) start ;;
  stop) stop ;;
  status) if healthy; then echo "running"; else echo "not running"; exit 1; fi ;;
  *) echo "usage: $0 start [--slow] | stop | status" >&2; exit 2 ;;
esac
