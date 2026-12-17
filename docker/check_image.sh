#!/usr/bin/env bash
# Runs inside the image. Fails if it holds a wallet, a key, an environment file, a database, a personal path or a log.
set -u
bad=0
cd /

found=$(find /app /data /home -xdev \( -iname 'coldkey*' -o -iname 'hotkey*' -o -iname '*.mnemonic' -o -iname '.env' -o -iname '.env.*' \
  -o -iname '*.pem' -o -iname 'id_rsa*' -o -iname '*.sqlite' -o -iname '*.sqlite3' -o -iname '*.db' -o -iname '*.log' \
  -o -iname 'private_catalog*' -o -iname 'wallets' -o -iname '.bittensor' -o -name '.git' \) 2>/dev/null \
  | grep -v '/app/subnet/.*hotkeys\.py$' || true)
hidden=$(find /app -mindepth 1 -maxdepth 1 -name '.*' 2>/dev/null || true)       # no dotfile or dot-folder at the top of the code
[ -n "$hidden" ] && found="$found
$hidden"
if [ -n "$(echo "$found" | tr -d '[:space:]')" ]; then echo "files that should not be in the image:"; echo "$found"; bad=1; fi

paths=$(grep -rIlE '(/home/[a-z][a-z0-9_-]*/\.(wardmoth|bittensor)|[A-Za-z]:\\Users\\|/mnt/[a-z]/Users/|/Users/[A-Za-z]+/)' /app 2>/dev/null \
  | grep -v -e '/app/docs/attack-run/' -e '/app/deploy/'      # deploy/ names the generic service account || true)
if [ -n "$paths" ]; then echo "personal paths in:"; echo "$paths"; bad=1; fi

[ "$bad" = 0 ] && echo "image contents: no wallet, key, environment file, database, log or personal path"
exit "$bad"
