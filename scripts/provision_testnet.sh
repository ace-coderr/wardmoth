#!/usr/bin/env bash
# Run the testnet provisioning until it finishes, resuming after dropped connections.
# Exit 3 from the script means the spend ceiling stopped it: do not retry.
set -u
cd "$(dirname "$0")/.."
PY="${PY:-$HOME/.venvs/wardmoth/bin/python}"
for attempt in $(seq 1 60); do
  "$PY" scripts/provision_subnet.py --network test --owner wardmoth-owner --miners 6 --max-burn 1.2 --stake 2 --max-total 12
  rc=$?
  [ "$rc" -eq 0 ] && { echo "provisioning finished"; exit 0; }
  [ "$rc" -eq 3 ] && { echo "stopped by the spend ceiling"; exit 3; }
  echo "attempt $attempt ended with code $rc; retrying in 45s"
  sleep 45
done
echo "gave up after 60 attempts"
exit 1
