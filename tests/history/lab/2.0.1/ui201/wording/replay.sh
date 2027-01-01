#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1 LANG=C LC_ALL=C
export TZ=Asia/Shanghai
shasum -a 256 -c cbi.sha256
for f in cbi/*.js; do
 PG_LUCI_CBI="$PWD/$f" PG_SOURCE="$PWD/../src" node ../src/tests/i18n_test.js >"$(basename "$f").log" 2>&1
done
python3 -B catalog.py > catalog.log
python3 -B bindings.py > bindings.log
node probe.js > probe.log
node timeouts.js > timeouts.log
cat catalog.log bindings.log probe.log timeouts.log
