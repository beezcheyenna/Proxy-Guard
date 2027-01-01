[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
while ! test -s logs/suite.rc;do sleep 8;done
test "$(cat logs/build.rc)" = 0
bash panels.sh
