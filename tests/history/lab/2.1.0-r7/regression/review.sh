[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for rev in 6 7;do
 (export CMPREV="$rev";python3 -Bu vm/renewcheck/route.py ow24 p2s candidate tproxy 6;echo $? >"logs/renewcheck-$rev.rc") >"logs/renewcheck-$rev.log" 2>&1 &
done
wait
for rev in 6 7;do test "$(cat logs/renewcheck-$rev.rc)" = 0; done
