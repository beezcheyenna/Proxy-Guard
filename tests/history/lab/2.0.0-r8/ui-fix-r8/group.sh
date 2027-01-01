#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd "$(dirname "$0")"
rev=$1; shift
for job in "$@";do
 while [ "$(find staging -mindepth 1 -maxdepth 1 -type d | wc -l)" -ge 4 ];do sleep 3;done
 bash start.sh "$rev" $job &
 sleep 2
done
wait
