[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for ver in 7 6;do
 (rc=0;export CMPREV=$ver TRIAL7=fast$ver;python3 -Bu vm/netfast/route.py ow24 p2s candidate tproxy 8 6 plain >logs/fast$ver.log 2>&1||rc=$?;echo "$rc" >logs/fast$ver.rc)&
done
wait
