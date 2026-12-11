#!/usr/bin/env bash
# Stop the local chain. Chain state is discarded on the next start.
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
bash "$REPO_ROOT/scripts/localnet.sh" stop
