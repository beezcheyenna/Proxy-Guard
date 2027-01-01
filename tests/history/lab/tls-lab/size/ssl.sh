#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -ex
source ./env.sh
mkdir -p "$out/ssl"; cd "$out/ssl"
extra=""
if [ "$v" = slim ]; then
extra="-DOPENSSL_SMALL_FOOTPRINT no-legacy no-module no-dso no-engine no-async no-tls1 no-tls1_1 no-dtls no-quic no-srtp no-srp no-psk no-cmp no-cms no-ts no-comp no-ssl-trace no-argon2 no-scrypt no-aria no-bf no-camellia no-cast no-gost no-idea no-md4 no-mdc2 no-ocb no-rc2 no-rc4 no-rc5 no-rmd160 no-seed no-siv no-whirlpool no-ec2m no-sm2 no-sm3 no-sm4"
fi
${cross}gcc -v
CFLAGS="$flags" LDFLAGS="$ldflags" "$D/dl/openssl-3.5.10/Configure" "$target" --cross-compile-prefix="$cross" --prefix=/usr --openssldir=/etc/ssl --libdir=lib shared no-apps no-tests no-docs $extra
make -j6 build_libs
make -j2 install_dev DESTDIR="$out/sys"
date -u
