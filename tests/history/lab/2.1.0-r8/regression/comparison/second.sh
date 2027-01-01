[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
while test "$(grep -c ' end ' logs/jobs.log || :)" -lt 20 && ! test -e logs/suite.rc;do sleep 10;done
test "$(cat logs/build.rc)" = 0
python3 -Bu comparison/runner.py 'sb-b7 7 ow24 p2s tproxy 10 6 power' 'sb-b8 8 ow24 p2s tproxy 10 6 power' 'ss-b8 8 is24 pwxr ss 12 6 power' 'ss-b7 7 is24 pwxr ss 12 6 power'
