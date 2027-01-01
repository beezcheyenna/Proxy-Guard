[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for z in a5 a0 a10 b10 b5 b0;do
 bash launch.sh defaults "$z" "${z:1}" 10 power &
 sleep 0.5
done
wait
