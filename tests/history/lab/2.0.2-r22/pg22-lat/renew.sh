[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
cd "$(dirname "$0")"
export PGLABVER=2.0.2-r22
pids=''
tag=$1; n=$2
for part in is24-pwxr-ss ow24-p2s-tproxy; do
 pair=${part%-*}
 python3 -Bu vm/renew/route.py "${pair%-*}" "${pair#*-}" candidate "${part##*-}" "$n" >"renew/logs/$tag-$part.log" 2>&1 &
 pids="$pids $!"
done
rc=0
for pid in $pids;do wait "$pid" || rc=1;done
tail -n 4 renew/logs/"$tag"-*.log
exit "$rc"
