#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd "$(dirname "$0")/.."
export CAP7=6
id=$1;shift
export GROUP7=flows-$id
test ! -f logs/flows-$id.log
printf '%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$id" "$*" >> flows/commands.tsv
if python3 -Bu scripts/flows/runner.py "$@" > logs/flows-$id.log 2>&1; then res=0; else res=$?; fi
cat logs/flows-$id.log
printf '%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$id" "$res" >> flows/end.tsv
exit "$res"
