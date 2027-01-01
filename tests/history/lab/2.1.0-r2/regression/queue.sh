[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
for i in $(seq 1 160); do if test -e candidate/result.json && test -e candidate/SHA256SUMS && test -x scratch/gencheck;then break;fi;sleep 2;done
python3 -B scripts/ipk.py >logs/candidate-contents.log 2>&1 || { tail -5 logs/candidate-contents.log;exit 1; }
python3 -Bu suite.py >logs/jobs.log 2>&1 || { tail -5 logs/jobs.log;exit 1; }
tail -n2 logs/jobs.log
