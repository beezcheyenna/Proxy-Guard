[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -euo pipefail
umask 077
set -- 24-x86_64
T="$PWD/sdk-$1"
st=$T/build_dir/$(basename "$T"/staging_dir/target-*)/luci-app-proxy-guard-2.0.2
for item in tls.mk build-tls.sh;do cmp "$st/$item" "src/package/src/$item";done
test -f "$st/.built"
cache=$(mktemp -d "$PWD/tmp/library.XXXXXXXX")
cp -a "$st/.tls" "$st/.build-flags" "$cache/"
sha256sum "$cache"/.tls/lib/*.a | cut -d' ' -f1 >logs/libs.initial
sed -e 's/ V=s "$st\/.pkgdir\/$p.installed"/ V=s prepare/' -e '/^sha256sum /d' sdk.sh >tmp/prepare.sh
bash tmp/prepare.sh "$1" >logs/prepare.log 2>&1
for item in tls.mk build-tls.sh Makefile net.h net-udp.c net-https.c net-ech.c pidwatch.h lease-watch.h observe.c permit.c;do cmp "$st/$item" "src/package/src/$item";done
cp -a "$cache/.tls" "$cache/.build-flags" "$st/"
sed -i "s|${PG_LAB_ROOT}/projects/2.0.2-r22/sdk-|$PWD/sdk-|g" "$st/.build-flags"; touch "$st/.tls/.built"
bash sdk.sh "$1" >logs/rel.log 2>&1 || { tail -9 logs/rel.log|cut -c1-152;exit 1; }
sha256sum "$st"/.tls/lib/*.a | cut -d' ' -f1 >logs/libs.final
cmp logs/libs.initial logs/libs.final
echo 'Bundled libraries verified'
export STAGING_DIR=$(echo "$T"/staging_dir/target-*)
python3 -B qa-package.py "$1" >logs/qa.log 2>&1 || { tail -8 logs/qa.log|cut -c1-224;exit 1; }
tail -2 logs/qa.log;date -u
