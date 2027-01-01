[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -e
a=$1
v=$2
if [ "$v" != compact ]; then
 bash link.sh "$a" "$v" >"$a-$v-link.log" 2>&1
 bash probe.sh "$a" "$v" >"$a-$v-probe.log" 2>&1
 python3 localtest.py "$a" "$v" >"$a-$v-local.log" 2>&1
else
 python3 localtest.py "$a" "$v" static >"$a-$v-local.log" 2>&1
 bash probe-static.sh "$a" "$v" >"$a-$v-probe.log" 2>&1
 TEST_DIR=probe-test python3 localtest.py "$a" "$v" probe-static >"$a-$v-probe-test.log" 2>&1
fi
NO_CONF=1 TEST_DIR=without-conf python3 localtest.py "$a" "$v" static >"$a-$v-missing.log" 2>&1
