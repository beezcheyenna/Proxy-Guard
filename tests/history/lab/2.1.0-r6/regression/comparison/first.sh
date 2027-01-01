[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
while ! test -s logs/build.rc;do sleep 1;done
test "$(cat logs/build.rc)" = 0
python3 -Bu comparison/runner.py 'ss-a5 5 is24 pwxr ss 12 6 power' 'ss-a6 6 is24 pwxr ss 12 6 power' 'sb-a6 6 ow24 p2s tproxy 10 6 power' 'sb-a5 5 ow24 p2s tproxy 10 6 power'
