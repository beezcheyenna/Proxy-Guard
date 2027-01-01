[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
export PGVER=r3
pids=()
for flags in 'fault 1 10' 'burst 2 10' 'check 2 3'; do
  read -r kind cycles rate <<<"$flags"
  export GROUP7="$PGVER-$kind"
  python3 -Bu special/runner.py ow25 p2x reload vless tcp guard "$cycles" "$rate" aligned "$kind" > logs/"$GROUP7".log 2>&1 & pids+=("$!")
done
status=0
for p in "${pids[@]}"; do wait "$p" || status=1; done
tail -n 4 logs/r3-{fault,burst,check}.log
exit $status
