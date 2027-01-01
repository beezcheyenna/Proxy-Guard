#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Called by the native makefile. Never install into the SDK or target root.
set -euo pipefail
cross=${1:?missing OpenWrt toolchain prefix}
ssl=${2:?missing OpenSSL archive}
curl=${3:?missing curl archive}
nghttp2=${4:?missing nghttp2 archive}
shift 4
cc=$(command -v "${cross}gcc")
arch=$("$cc" -dumpmachine)
case "$arch" in
    x86_64-*-linux-musl*) target=linux-x86_64 ;;
    aarch64-*-linux-musl*) target=linux-aarch64 ;;
    *) echo "Unsupported TLS toolchain: $arch" >&2; exit 1 ;;
esac

# OpenSSL adds the cross prefix itself. Keep the SDK's pkg-config, includes
# and libraries out of curl, and the parent's make overrides out of OpenSSL.
unset CC CXX CPP AR AS LD NM RANLIB STRIP CROSS_COMPILE CFLAGS CPPFLAGS LDFLAGS \
    MAKEFLAGS MFLAGS MAKEOVERRIDES PKG_CONFIG_PATH PKG_CONFIG_LIBDIR
export LC_ALL=C
work=$(mktemp -d "$PWD/.tls-build.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
root="$work/sys/usr"
mkdir "$work/openssl" "$work/curl" "$work/nghttp2"
tar -xJf "$nghttp2" --strip-components=1 -C "$work/nghttp2"
tar -xzf "$ssl" --strip-components=1 -C "$work/openssl"
tar -xJf "$curl" --strip-components=1 -C "$work/curl"
flags="$* -Oz -flto=3 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2"
flags+=" -ffunction-sections -fdata-sections -fno-semantic-interposition"
flags+=" -fno-asynchronous-unwind-tables -fno-unwind-tables -ffile-prefix-map=$work=."
(
    cd "$work/openssl"
    AR=gcc-ar RANLIB=gcc-ranlib CFLAGS="$flags" \
    perl ./Configure "$target" --cross-compile-prefix="$cross" --prefix=/usr \
        --openssldir=/etc/ssl --libdir=lib -DOPENSSL_SMALL_FOOTPRINT \
        no-shared no-apps no-tests no-docs no-legacy no-module no-dso \
        no-async no-tls1 no-tls1_1 no-dtls no-quic no-srtp no-srp no-psk \
        no-cmp no-cms no-ts no-comp no-ssl-trace no-argon2 no-scrypt no-aria \
        no-bf no-camellia no-cast no-gost no-idea no-md4 no-mdc2 no-ocb \
        no-rc2 no-rc4 no-rc5 no-rmd160 no-seed no-siv no-whirlpool no-ec2m \
        no-sm2 no-sm3 no-sm4 no-err no-filenames no-dgram no-nextprotoneg \
        no-ui-console no-multiblock no-thread-pool no-tls1-method no-tls1_1-method \
        no-dtls1-method no-dtls1_2-method
    make -j3 build_libs
    make -j2 install_dev DESTDIR="$work/sys"
)

common=(
    -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR="${arch%%-*}"
    -DCMAKE_C_COMPILER="$cc" -DCMAKE_AR="$(command -v "${cross}gcc-ar")"
    -DCMAKE_RANLIB="$(command -v "${cross}gcc-ranlib")"
    -DCMAKE_FIND_ROOT_PATH="$root;$(dirname "$cc")/.."
    -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=ONLY
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS_RELEASE="$flags -DNDEBUG"
    -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=lib
)
cmake -G Ninja -S "$work/nghttp2" -B "$work/h2" "${common[@]}" \
    -DENABLE_LIB_ONLY=ON -DENABLE_DOC=OFF -DBUILD_TESTING=OFF \
    -DBUILD_STATIC_LIBS=ON -DBUILD_SHARED_LIBS=OFF
cmake --build "$work/h2" -j 3
DESTDIR="$work/sys" cmake --install "$work/h2"
test -s "$root/lib/libnghttp2.a"

# Retain HTTP(S), SOCKS5 hostname resolution, username/password and IPv6.
disabled=()
for feature in IPFS ALTSVC COOKIES BEARER_AUTH DIGEST_AUTH KERBEROS_AUTH \
    NEGOTIATE_AUTH AWS DICT DOH FILE FTP GETOPTIONS GOPHER HEADERS_API HSTS \
    IMAP LDAP LDAPS MIME MQTT NETRC POP3 PROGRESS_METER RTSP SMTP WEBSOCKETS \
    TELNET TFTP VERBOSE_STRINGS; do
    disabled+=("-DCURL_DISABLE_${feature}=ON")
done
cmake -G Ninja -S "$work/curl" -B "$work/build" "${common[@]}" \
    -DCURL_USE_PKGCONFIG=OFF -DCURL_USE_CMAKECONFIG=OFF \
    -DBUILD_STATIC_LIBS=ON -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF \
    -DBUILD_EXAMPLES=OFF -DBUILD_CURL_EXE=OFF -DBUILD_LIBCURL_DOCS=OFF \
    -DBUILD_MISC_DOCS=OFF -DENABLE_CURL_MANUAL=OFF \
    -DUSE_ECH=ON -DCURL_USE_OPENSSL=ON -DOPENSSL_ROOT_DIR="$root" -DOPENSSL_INCLUDE_DIR="$root/include" \
    -DOPENSSL_SSL_LIBRARY="$root/lib/libssl.a" -DOPENSSL_CRYPTO_LIBRARY="$root/lib/libcrypto.a" \
    -DCURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt -DCURL_CA_PATH=none \
    -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF -DUSE_NGHTTP2=ON \
    -DNGHTTP2_INCLUDE_DIR="$root/include" -DNGHTTP2_LIBRARY="$root/lib/libnghttp2.a" \
    -DUSE_LIBIDN2=OFF -DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF \
    -DENABLE_IPV6=ON -DENABLE_THREADED_RESOLVER=ON "${disabled[@]}"
cmake --build "$work/build" -j 3
DESTDIR="$work/sys" cmake --install "$work/build"
mkdir -p .tls/lib
cp -R "$root/include/curl" "$root/include/openssl" .tls/
cp "$root"/lib/{libcurl,libnghttp2,libssl,libcrypto}.a .tls/lib/
