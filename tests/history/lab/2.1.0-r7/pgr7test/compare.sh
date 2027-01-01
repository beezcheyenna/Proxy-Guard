[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for w in a b c;do
 rc=0
 python3 -Bu comparison/runner.py "${w}16 6 ow24 p2s tproxy 10 6 power" "${w}17 7 ow24 p2s tproxy 10 6 power" "${w}27 7 ow24 p2s tproxy 10 6 power" "${w}26 6 ow24 p2s tproxy 10 6 power" || rc=$?
 echo "$rc" >"logs/$w.rc"
done
