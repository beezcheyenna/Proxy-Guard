#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
source ./env
export PG_LUCI_CBI="$PWD/checks/cbi.js"
export PG_SOURCE="$PWD/final"
cd final
for f in package/root/www/luci-static/resources/view/proxy-guard/overview.js tests/{native_browser_layout,ui_test}.js;do node --check "$f";done
node tests/ui_test.js
node tests/setup_ui_test.js
node tests/i18n_test.js
python3 -B -c 'import sys;sys.path.insert(0,"tools");import build_translations;build_translations.verify()'
python3 -B -m unittest discover -s tools/tests
python3 -B tools/check_docs.py
