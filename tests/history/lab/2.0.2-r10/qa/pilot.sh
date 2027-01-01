[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
export PGVER=r10 CAP7=8
trial(){
 local code=$1;shift
 local r=0
 "$@" >"logs/$code.task" 2>&1 ||r=$?
 echo "$(date -u +%T) $code $r" >>logs/pilot.out
}
trial life-ow24-fresh python3 -Bu vm/life/host.py ow24:fresh &
trial life-is24-remove python3 -Bu vm/life/removal.py is24:remove &
trial extra-restart bash one extra-restart ow24 p2x restart vless tcp &
trial trace-guard bash one trace-guard ow24 p2x reload vless tcp guard 3 3 aligned &
trial matrix-ow24-p2x bash one matrix-ow24-p2x ow24 p2x cycle vless tcp &
wait
cat logs/pilot.out
