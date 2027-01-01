#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu -o pipefail
umask 077
cd "$(dirname "$0")"
export CAP7=8
for fw in ow25 is24; do
 export GROUP7="upgrade-$fw-${1:-a}"
 (set -C; : > "logs/$GROUP7.log")
 echo "$GROUP7"; date -u
 if ! python3 -Bu scripts/upgrade/runner.py "$fw" none ui-grid >>"logs/$GROUP7.log" 2>&1; then tail -7 "logs/$GROUP7.log"; fi
done
date -u
