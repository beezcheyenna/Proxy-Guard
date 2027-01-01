[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
export PGLABVER=2.0.2-$1
python3 -Bu vm/life/test.py ow24 >logs/$1-ow24.log 2>&1 & ab=$!
python3 -Bu vm/life/test.py ow25 >logs/$1-ow25.log 2>&1 & cd=$!
rc=0
wait "$ab" || rc=1
wait "$cd" || rc=1
tail -n 8 logs/$1-ow*.log
exit $rc
