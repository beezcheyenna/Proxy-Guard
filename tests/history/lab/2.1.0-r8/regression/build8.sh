[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
while ! test -s logs/tls.rc;do sleep 2;done
test "$(cat logs/tls.rc)" = 0
test "$(cat logs/prepare.rc)" = 0
st=$(echo "$W"/sdk-24-x86_64/build_dir/target-*/luci-app-proxy-guard-2.1.0)
for x in Makefile tls.mk build-tls.sh;do cmp "$st/$x" "src/package/src/$x";done
test -s "$st/.build-flags";test -f "$st/.tls/.built"
mkdir "$W"/tls-copy
cp -a "$st"/{.build-flags,.tls} "$W"/tls-copy/
(cd "$W";export HOME="$W/home" TMPDIR="$W/tmp";bash prepare.sh 24-x86_64 > "$R/logs/prepare8.log" 2>&1)
for x in src/package/src/*;do cmp "$x" "$st/${x##*/}";done
cp -a "$W"/tls-copy/{.build-flags,.tls} "$st/"
bash begin.sh
