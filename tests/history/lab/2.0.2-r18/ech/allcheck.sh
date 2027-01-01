[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
export PG_SOURCE="$PWD/src"
export PG_LUCI_CBI="${PG_LUCI_CBI:?Specify a matching cbi.js}"
rsync -a src/docs/ final/src/docs/
(cd src; python3 -B tools/check_docs.py) >logs/docs.log 2>&1 || { tail -4 logs/docs.log|cut -c1-214;exit 1; }
cat logs/docs.log
(cd src; python3 -B -m unittest discover -s tools/tests -v) >logs/unit.log 2>&1 || { tail -14 logs/unit.log|cut -c1-214;exit 1; }
tail -4 logs/unit.log
for k in ui_test setup_ui_test i18n_test;do node src/tests/$k.js >logs/$k.log 2>&1 || { tail -10 logs/$k.log|cut -c1-214;exit 1; };tail -2 logs/$k.log |cut -c1-214;done
date -u
