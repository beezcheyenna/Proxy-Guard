#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
name=$1
a=armsr
[[ $name != *x86_64 ]] || a=x86
export RUNTIME=runtime
[[ $name != 24-* ]] || export RUNTIME=runtime24
out=$a/$name
sdk=$PWD/sdk-$name
export STAGING_DIR=$(echo "$sdk"/staging_dir/target-*)
lib=$(echo "$sdk"/build_dir/target-*/luci-app-*/.tls)
python3 -B qa-package.py "$name"
dir=$PWD/$out/static
test -s "$dir/proxy_guard_native.so"
TEST_DIR=local python3 localtest.py "$a" "$name" static
export NO_CONF=1
python3 catest.py "$a" "$name"
for suite in heartbeat bridge bundle both; do
 TEST_DIR="$suite" python3 "$suite.py" "$a" "$name"
done
if [[ $name = *x86_64 || $name = *a72 ]]; then
  "$sdk"/staging_dir/toolchain-*/bin/*musl-gcc -Oz -flto=2 -I"$lib" -o "$out/probe-static" probe.c "$lib"/lib/{libcurl,libssl,libcrypto}.a -ldl -pthread -Wl,--gc-sections,-z,noexecstack
  TEST_DIR=probe-test python3 localtest.py "$a" "$name" probe-static
fi
echo "QA PASS $name"
