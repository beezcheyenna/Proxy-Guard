[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
while ! test -s logs/build.rc;do sleep 1;done
test "$(cat logs/build.rc)" = 0
python3 -Bu comparison/runner.py 'ss-a7 7 is24 pwxr ss 12 6 power' 'ss-a8 8 is24 pwxr ss 12 6 power' 'sb-a8 8 ow24 p2s tproxy 10 6 power' 'sb-a7 7 ow24 p2s tproxy 10 6 power'
