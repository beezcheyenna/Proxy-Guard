[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
for i in $(seq 1 90);do
 test -s r3/checks/locked.sha256 && break
 sleep 2
done
test -s r3/checks/locked.sha256
for ver in r2 r3; do
 PGVER="$ver" GROUP7="$ver-offset" python3 -Bu shifted/runner.py ow25 p2x reload vless tcp guard 3 3 aligned defaults >logs/"$ver-offset".log 2>&1 &
 if [[ $ver == r2 ]]; then pid=$!;else pid2=$!; fi
done
rc=0
wait $pid || rc=1
wait $pid2 || rc=1
tail -n 3 logs/*-offset.log
exit $rc
