[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -ex
source ./env.sh
lib=$out/sys/usr/lib
${cross}gcc $flags -Oz -flto=2 -I"$D/dl/curl-8.23.0/include" -o "$out/probe-static" probe.c "$lib/libcurl.a" "$lib/libssl.a" "$lib/libcrypto.a" -ldl -pthread -Wl,--gc-sections
