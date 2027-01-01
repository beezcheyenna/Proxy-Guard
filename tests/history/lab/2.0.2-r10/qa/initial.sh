[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077; export PGVER=r10 CAP7=8
runitem(){
 local code=$1;shift
 local r=0
 "$@" >"logs/$code.task" 2>&1 ||r=$?
 echo "$(date -u +%T) $code $r" >>logs/pilot.out
}
runitem extra-restart bash one extra-restart ow24 p2x restart vless tcp & pid1=$!
runitem life-ow24-fresh python3 -Bu vm/life/host.py ow24:fresh & pid2=$!
runitem trace-guard bash one trace-guard ow24 p2x reload vless tcp guard 3 3 aligned & pid3=$!
runitem matrix-ow24-p2x bash one matrix-ow24-p2x ow24 p2x cycle vless tcp & pid4=$!
for pid in $pid1 $pid2 $pid3 $pid4;do wait "$pid";done
