[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
export PGVER=$1
shift
pids=()
for rate in "$@"; do
  export GROUP7="$PGVER-hb$rate"
  python3 -Bu rig/runner.py ow25 p2x reload vless tcp guard 3 "$rate" aligned >logs/"$GROUP7".log 2>&1 & pids+=("$!")
done
status=0
for p in "${pids[@]}"; do wait "$p" || status=1; done
tail -n 6 logs/"$PGVER"-hb*.log
exit $status
