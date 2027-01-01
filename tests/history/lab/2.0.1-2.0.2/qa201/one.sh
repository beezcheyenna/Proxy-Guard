#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
case "$1" in
 feature-*|extra-*|check-*|pair-*) echo "pending 2.0.2 $*" >>logs/redirect-to-next; exit 0;;
esac
export GROUP7=$1; shift
date -u >>logs/times-$GROUP7
python3 -Bu scripts/current/runner.py "$@" >logs/$GROUP7.log 2>&1
echo "$? $(date -u) $GROUP7" |tee -a logs/netdone
