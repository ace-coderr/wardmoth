#!/usr/bin/env bash
# Shared settings for every Wardmoth script. Source it, do not run it.
# Runs inside WSL 2 or Linux only (Bittensor does not support native Windows).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export REPO_ROOT
export WARDMOTH_HOME="${WARDMOTH_HOME:-$HOME/.wardmoth}"
export WARDMOTH_VENV="${WARDMOTH_VENV:-$HOME/.venvs/wardmoth}"
export WARDMOTH_LOGS="$WARDMOTH_HOME/logs"
export LOCALNET_TAG="${LOCALNET_TAG:-devnet}"
# Localnet wallets are kept apart from testnet wallets on purpose, so a
# localnet script can never touch a testnet key and vice versa.
export LOCALNET_WALLET_PATH="${LOCALNET_WALLET_PATH:-$WARDMOTH_HOME/wallets/localnet}"
export PY="$WARDMOTH_VENV/bin/python"
mkdir -p "$WARDMOTH_HOME" "$WARDMOTH_LOGS"
chmod 700 "$WARDMOTH_HOME"

ensure_venv() {
  if [ ! -x "$PY" ]; then
    python3 -m venv "$WARDMOTH_VENV"
  fi
  "$PY" -m pip install -q --upgrade pip
  "$PY" -m pip install -q -r "$REPO_ROOT/requirements.txt"
  "$PY" -m pip install -q -e "$REPO_ROOT"
}
