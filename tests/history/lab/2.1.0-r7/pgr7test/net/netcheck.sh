[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for ver in 7 6;do
 (rc=0;export CMPREV=$ver TRIAL7=net$ver;python3 -Bu vm/netprobe/route.py ow24 p2s candidate tproxy 8 6 plain >logs/net$ver.log 2>&1||rc=$?;echo "$rc" >logs/net$ver.rc)&
done
wait
