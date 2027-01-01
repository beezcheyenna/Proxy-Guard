[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -e
RUNTIME=runtime24 NO_CONF=1 TEST_DIR=runtime24-test python3 localtest.py "$1" "$2" static >"$1-$2-24.log" 2>&1
