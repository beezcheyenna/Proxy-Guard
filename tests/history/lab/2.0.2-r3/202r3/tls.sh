[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
python3 -Bu r3/vm/life/test.py ow24 >logs/ow24.log 2>&1 & ab=$!
python3 -Bu r3/vm/life/test.py ow25 >logs/ow25.log 2>&1 & cd=$!
rc=0
wait "$ab" || rc=1
wait "$cd" || rc=1
tail -n 8 logs/ow*.log
exit $rc
