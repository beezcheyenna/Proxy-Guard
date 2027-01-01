[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
# Join the original first round started early when the 25 client tests finished.
for tries in $(seq 1 800);do
 if test -s logs/aligned-round-one.rc;then
  cat logs/aligned-round-one.log
  exit "$(cat logs/aligned-round-one.rc)"
 fi
 sleep 3
done
exit 124
