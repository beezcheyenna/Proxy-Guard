#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd "$(dirname "$0")/.."
while ! test -s flows/end.tsv; do sleep 2; done
while read -r id platform client test arg; do
 if ! test -e logs/flows-$id.log; then
   bash flows/run.sh "$id" "$platform" "$client" "$test" ${arg:+"$arg"} || true
 fi
done < flows/plan
