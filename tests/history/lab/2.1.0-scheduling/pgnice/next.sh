[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for spec in 'renewals renew0 0 6 plain 0' 'cross x10 10 12 plain 2' 'cross y0 0 12 plain 3' 'cross y10 10 12 plain 1' 'cross y5 5 12 plain 0' 'renewals renew10 10 6 plain 1';do
 set -- $spec
 bash launch.sh "$@" &
 sleep .45
done
wait
