#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -ex
source ./env.sh
lib=$out/sys/usr/lib
rt=$D/linklib/$a
inc=$D/headers
mkdir -p "$out"/{obj,static,mixed,control}
cd "$out/obj"
objs="native.o signature.o common.o permit.o inventory.o net.o net-https.o net-udp.o"
make -j2 -f "$D/src/package/src/Makefile" VPATH="$D/src/package/src" CC="${cross}gcc" CFLAGS="-Os $cpu -fstack-protector-strong -D_FORTIFY_SOURCE=2 -I$D/dl/curl-8.23.0/include -I$inc" $objs
for mode in static; do
case $mode in
control) libs="$lib/libcurl.so";;
static) libs="$lib/libcurl.a $lib/libssl.a $lib/libcrypto.a";;
mixed) libs="$lib/libcurl.a $lib/libssl.so $lib/libcrypto.so";;
esac
so="$out/$mode/proxy_guard_native.so"
${cross}gcc "$cpu" -shared -Oz -flto=2 -Wl,--version-script="$D/visible.map",-z,defs,-z,relro,-z,now,--gc-sections,--exclude-libs,ALL,-Map="$out/$mode/link.map" -Wl,-rpath-link,"$lib" -o "$out/$mode/unstripped" $objs "$rt/liblua.so" $libs "$rt/libjson-c.so" -ldl -pthread
${cross}strip --strip-unneeded -o "$so" "$out/$mode/unstripped"
readelf -d "$so" |grep -E 'SONAME|NEEDED|RPATH|RUNPATH'
${cross}nm -D --defined-only "$so" >"$out/$mode/exports"
wc -c "$so"
done
