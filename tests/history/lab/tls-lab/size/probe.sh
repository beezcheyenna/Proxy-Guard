[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -ex
source ./env.sh
lib=$out/sys/usr/lib
${cross}gcc $flags -I"$D/dl/curl-8.23.0/include" -o "$out/probe" probe.c "$lib/libcurl.so" -Wl,-rpath-link,"$lib"
