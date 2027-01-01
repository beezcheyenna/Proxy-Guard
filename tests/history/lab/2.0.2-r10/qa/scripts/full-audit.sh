[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
bash scripts/pull-results.sh
bash scripts/check-live.sh
for s in packets tcp-retries windows after-reload concurrency;do python3 -B scripts/$s.py >checks/$s.log;done
python3 -B scripts/results-check.py --final
