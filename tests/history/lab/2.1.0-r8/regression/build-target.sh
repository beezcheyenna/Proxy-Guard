#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -euo pipefail
umask 077
name=$1
S=${PG_LAB_ROOT}/tmp/lab-base/build/sdk-offline-$name
T="$W/sdk-$name"
p=luci-app-proxy-guard
test ! -e "$T"
mkdir -p "$T"/{tmp,dl,staging_dir,package} "$T/package/$p"
cp -a "$S"/{.config,rules.mk,include,scripts} "$T/"
cp -a "$S"/staging_dir/target-* "$T"/staging_dir/
ln -s "$S"/staging_dir/{host,toolchain-*} "$T"/staging_dir/
cp "$W"/dl/* "$T"/dl/
for x in usr/include/curl usr/lib/libcurl.so; do
 for f in "$T"/staging_dir/target-*/"$x";do
  if [ -e "$f" ] || [ -L "$f" ]; then mv "$f" "$T/excluded-${x##*/}"; fi
 done
done
cp -a "$W/src/package/." "$T/package/$p/"
st=$T/build_dir/$(basename "$T"/staging_dir/target-*)/$p-2.1.0
export PATH="$T/staging_dir/host/bin:/usr/bin:/bin" TOPDIR="$T" OPENWRT_BUILD=1
export SOURCE_DATE_EPOCH=1767225600
nice -n 15 make -C "$T/package/$p" CONFIG_PACKAGE_luci-app-proxy-guard=m V=s "$st/.pkgdir/$p.installed"
sha256sum "$st"/proxy_guard_native.so

