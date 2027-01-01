[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
python3 -Bu jobs.py 'time-busy-A timer mtrace is24 pwxr ss 10 6 normal' 'time-busy-B timerb mtrace is24 pwxr ss 10 6 normal' 'time-renew-B timerb rtrace ow24 p2s tproxy 8 0 normal' 'time-renew-A timer rtrace ow24 p2s tproxy 8 0 normal'
