#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
for fw in ow25 ow24; do
 export GROUP7=boundary-$fw
 python3 -Bu scripts/boundary/runner.py "$fw" pwxr exitext vless tcp >logs/$GROUP7.log 2>&1
 echo "$? $(date -u) $GROUP7" >>logs/additional
done
for focus in rollback cancel; do
 bash one.sh check-$focus ow25 pwxr $focus vless tcp
done
