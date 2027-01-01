[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
mkdir -p hostnet/run
cd src/package/src
root=$(cd ../../..;pwd)
gcc -std=gnu17 -fPIC -O2 -Wall -Wextra -Wformat=2 -D_GNU_SOURCE -DPG_VERSION='"2.0.2"' -DPG_NET_RUNTIME="\"$root/hostnet/run\"" -I/usr/include/lua5.1 -I"$root"/sslhost/include -I"$root"/curlsrc/include -shared -Wl,-z,defs,--version-script=native.map,--exclude-libs,ALL -o "$root/hostnet/proxy_guard_native.so" native.c signature.c common.c permit.c inventory.c net.c net-https.c net-ech.c net-udp.c -llua5.1 "$root"/curlbuild/lib/libcurl.a "$root"/ngdev/lib/libnghttp2.a "$root"/sslhost/libssl.a "$root"/sslhost/libcrypto.a -ljson-c -ldl -pthread
cd "$root"; LUA_CPATH="$root/hostnet/?.so;;" lua5.1 -e "assert(require 'proxy_guard_native');print('host native ok')"
