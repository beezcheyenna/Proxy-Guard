[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
. ./env
for line in "$@"; do
 set -- $line
 fw=$1; kind=$2; shift 2
 while [ "$(pgrep -c qemu-system || true)" -ge 14 ]; do sleep 7; done
 python3 -B -u bin/launch.py stability "$fw" "$kind" activate=0 limit=1050 "$@" >"$kind-2.log" 2>&1 &
 sleep 1
done
wait
