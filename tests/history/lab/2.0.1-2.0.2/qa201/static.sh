[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
export PG_SOURCE=$PWD/src
cd src
checkcase(){
 local key=$1;shift
 "$@" > ../logs/test-$key 2>&1; echo "$key $?" ;tail -2 ../logs/test-$key |cut -c1-170
}
checkcase docs python3 -B tools/check_docs.py
checkcase tools python3 -B -m unittest discover -s tools/tests -v
checkcase translation python3 -B -c 'import sys;sys.path.insert(0,"tools");import build_translations;build_translations.verify()'
for t in i18n setup_ui ui;do checkcase $t node tests/${t}_test.js;done
for t in postinst_setup_retry_test setup_dispatch_test;do checkcase $t python3 -B tests/$t.py;done
for f in package/root/www/luci-static/resources/{proxy_guard*,view/proxy-guard/*}.js;do checkcase ${f##*/} node --check "$f";done
