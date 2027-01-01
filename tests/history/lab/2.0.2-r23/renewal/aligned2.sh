[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
rc=0;pids=""
for part in candidate:ow24-p2s-tproxy prev:ow24-p2s-tproxy candidate:is24-pwxr-ss prev:is24-pwxr-ss;do
 side=${part%:*};spec=${part#*:};pair=${spec%-*};mode=${spec##*-}
 export PGLABVER=2.0.2-r23
 if test "$side" = prev;then export PGLABVER=2.0.2-r22;fi
 python3 -Bu vm/synced/route.py "${pair%-*}" "${pair#*-}" "$side" "$mode" 6 >"synced/round2/$side-${pair%-*}.log" 2>&1 &
 pids="$pids $!"
done
for pid in $pids;do wait "$pid" || rc=1;done
tail -n3 synced/round2/*.log|cut -c1-136;exit "$rc"
