[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
. "$W/env"
export PYTHONPATH=$W/bin E=$W/full-retest-102/ui
cd "$E"
for arg in "$@"; do
 set -- $arg
 while [ "$(pgrep -c qemu-system || true)" -ge 12 ] || [ "$(awk '/MemAvailable/ {print $2}' /proc/meminfo)" -lt 12582912 ]; do sleep 9; done
 python3 -B -u runner.py "$@" >"$2-run.log" 2>&1 &
 sleep 3
done
wait
