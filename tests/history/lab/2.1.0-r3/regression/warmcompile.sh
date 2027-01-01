[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
r=$PWD;w=$(cat logs/work)
(
 cd "$w"
 st=$(echo "$w"/sdk-24-x86_64/build_dir/target-*/luci-app-proxy-guard-2.1.0)
 for i in $(seq 1 400);do if grep -q '  .*/proxy_guard_native.so$' logs/prewarm.log && test -e "$st/.pkgdir/luci-app-proxy-guard.installed";then break;fi;sleep 2;done
 test -e "$st/.pkgdir/luci-app-proxy-guard.installed"
 mkdir cache
 for f in tls.mk Makefile build-tls.sh;do cmp "$st/$f" src/package/src/$f;done
 cp -a "$st/.tls" "$st/.build-flags" cache/
 sed -e 's|V=s .*|V=s prepare|' -e '/^sha256sum /d' sdk.sh >prepare.sh
 export HOME="$w/home" TMPDIR="$w/tmp"
 bash prepare.sh 24-x86_64 > "$r/logs/prepare.log" 2>&1
 for f in src/package/src/*;do if [ -f "$f" ];then cmp "$f" "$st/${f##*/}";fi;done
 test ! -e "$st/.built"
 cp -a cache/. "$st/"
)
bash compile.sh
