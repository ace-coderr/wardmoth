#!/usr/bin/env bash
# One command: Python env, local chain, wallets, subnet, validator + 5 miners.
#   bash scripts/localnet_up.sh            (run from WSL 2 or Linux)
#   bash scripts/localnet_up.sh --slow     real 12 s blocks instead of 0.25 s
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
ensure_venv
bash "$REPO_ROOT/scripts/localnet.sh" start "${1:-}"
LOCALNET_WALLET_PATH="$LOCALNET_WALLET_PATH" "$PY" "$REPO_ROOT/scripts/bootstrap_localnet.py"
