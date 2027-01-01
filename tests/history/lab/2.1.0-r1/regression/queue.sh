[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
export PYTHONDONTWRITEBYTECODE=1 PGLABVER=2.1.0-r1
for i in $(seq 1 180);do
 if test -e candidate/result.json && test -e candidate/SHA256SUMS && test -x scratch/gencheck;then break;fi
 sleep 5
done
test -e candidate/result.json
python3 -B scripts/ipk.py >logs/candidate-contents.log 2>&1 || { tail -8 logs/candidate-contents.log;exit 1; }
date -u
bash pw27.sh >logs/pw27.log 2>&1 & pw=$!
sleep 12
python3 -Bu regression_jobs.py >logs/regression_jobs.log 2>&1 & suite=$!
rc=0;wait "$pw" || rc=1
echo "PassWall27 done" "$rc"
wait "$suite" || rc=1
tail -n2 logs/regression_jobs.log; date -u;exit "$rc"
