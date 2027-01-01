[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
export PGVER=r4
GROUP7=r4-p384-cycle python3 -Bu vm/rig/runner.py ow25 p2x cycle vless tcp p384 >logs/net-cycle.log 2>&1 & a=$!
GROUP7=r4-default-reload python3 -Bu vm/rig/runner.py ow25 p2x reload vless tcp guard 1 3 aligned >logs/net-reload.log 2>&1 & b=$!
rc=0; wait "$a" || rc=1; wait "$b" || rc=1
tail -n 9 logs/net-*.log
exit $rc
