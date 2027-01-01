#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
while [ "$(wc -l <logs/netdone)" -lt 10 ];do sleep 12;done
python3 -Bu campaign.py house 1 >logs/house.queue 2>&1
python3 -Bu campaign.py pair 1 >logs/pair.queue 2>&1
