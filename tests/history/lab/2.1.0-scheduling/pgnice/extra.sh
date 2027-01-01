[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for pr in 5 0 10;do
 bash launch.sh extra "obs$pr" "$pr" 10 plain &
 sleep 1
done
wait
