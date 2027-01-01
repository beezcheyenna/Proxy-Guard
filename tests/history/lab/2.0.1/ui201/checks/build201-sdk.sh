#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -eu
name=$1
S=${PG_LAB_ROOT}/tmp/lab-base/build/sdk-offline-$name
T=$PWD/sdk-$name
p=luci-app-proxy-guard
if ! test -d "$T"; then
 mkdir -p "$T"/{tmp,dl,staging_dir,package}
 cp -a "$S"/{.config,rules.mk,include,scripts} "$T/"
 cp -a "$S"/staging_dir/target-* "$T"/staging_dir/
 cp -a "$S"/staging_dir/{host,toolchain-*} "$T"/staging_dir/
 cp dl/* "$T"/dl/
 printf "#!/bin/sh\nexit 73\n" >"$T/scripts/download.pl"
 mv "$T"/staging_dir/target-*/usr/include/curl "$T/excluded-curl"
 mv "$T"/staging_dir/target-*/usr/lib/libcurl.so "$T/excluded-libcurl.so"
fi
mkdir -p "$T/package/$p"
cp -a src/package/. "$T/package/$p/"
st=$T/build_dir/$(basename "$T"/staging_dir/target-*)/$p-2.0.1
export PATH="$T/staging_dir/host/bin:/usr/bin:/bin" TOPDIR="$T" OPENWRT_BUILD=1 
export SOURCE_DATE_EPOCH=1767225600
nice -n 16 make -C "$T/package/$p" CONFIG_PACKAGE_luci-app-proxy-guard=m V=s "$st/.pkgdir/$p.installed"
sha256sum "$st"/proxy_guard_native.so
