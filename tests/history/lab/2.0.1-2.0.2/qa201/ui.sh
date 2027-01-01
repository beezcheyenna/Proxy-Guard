#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
export CAP7=8 PYTHONDONTWRITEBYTECODE=1 
while read -r d fw args; do
 export GROUP7=$d-$fw-${RANDOM}
 python3 -Bu scripts/$d/runner.py $fw $args > logs/$GROUP7.log 2>&1
 echo "$(date -u) $GROUP7 $?" 
done
