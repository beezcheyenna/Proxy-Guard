[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
export PGLABVER=2.1.0-r1 PYTHONDONTWRITEBYTECODE=1
rc=0
python3 -Bu vm/life/route.py is24 nkr candidate restart >logs/is24-nkr-restart.log 2>&1 &
nikki=$!
for s in renew aligned aligned2;do
 date -u
 bash "$s.sh" focus 6 >"logs/$s.log" 2>&1 || rc=1
 echo "$s $rc"
done
wait "$nikki" || rc=1
exit "$rc"
