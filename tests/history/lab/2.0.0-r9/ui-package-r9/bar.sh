#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
cd "$(dirname "$0")"
export CAP7=8
for fw in ow25 is24; do
 for i in 8 9; do
  export GROUP7="bar$i-$fw-${1:-a}"
  (set -C; : > "logs/$GROUP7.log")
  date -u; echo "$GROUP7"
  if ! python3 -Bu "scripts/bar$i/runner.py" "$fw" none ui-grid >>"logs/$GROUP7.log" 2>&1; then tail -6 "logs/$GROUP7.log"; fi
 done
done
date -u
