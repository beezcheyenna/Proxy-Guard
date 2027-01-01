#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
for fw in ow25 is24 is25;do
 export GROUP7=notice-$fw
 python3 -Bu scripts/notices/runner.py "$fw" none ui-notices >logs/$GROUP7.log 2>&1
 echo "$? $(date -u) $GROUP7" >>logs/notice-results
done
