#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
cd "$(dirname "$0")"
export PG_SOURCE=$PWD/src
for script in tests/ui_test.js tests/setup_ui_test.js; do node src/$script; done
for cbi in checks/cbi/*.js; do echo "== $cbi =="; PG_LUCI_CBI=$PWD/$cbi node src/tests/i18n_test.js; done
