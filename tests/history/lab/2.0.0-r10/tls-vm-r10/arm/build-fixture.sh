#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -euo pipefail
export TMPDIR="$PWD/tmp" HOME="$PWD/home"
sdk=${PG_LAB_ROOT}/projects/tls-impl/final/sdk-25-aarch64_generic
export STAGING_DIR=$(echo "$sdk"/staging_dir/target-*)
export PATH=$(echo "$sdk"/staging_dir/toolchain-*/bin):/usr/bin:/bin
incl=${PG_LAB_ROOT}/projects/tls-size/next/armsr/lean/sys/usr/include
lib=$(echo "$sdk"/build_dir/target-*/luci-app-*/.tls/lib)
nice -n 14 aarch64-openwrt-linux-musl-gcc -Os -pipe -I"$incl" -flto=2 -o fixture/loopback fixture/loopback.c "$lib/libssl.a" "$lib/libcrypto.a" -pthread -ldl -Wl,-z,noexecstack,-z,relro,-z,now,--gc-sections
aarch64-openwrt-linux-musl-strip --strip-unneeded fixture/loopback
readelf -d fixture/loopback | grep NEEDED
