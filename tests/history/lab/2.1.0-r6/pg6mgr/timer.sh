[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
export HOME=$A/home TMPDIR=$A/tmp
export STAGING_DIR=$(echo "$W"/sdk-24-x86_64/staging_dir/target-*)
export PATH=$(echo "$W"/sdk-24-x86_64/staging_dir/toolchain-*/bin):$PATH
export SOURCE_DATE_EPOCH=1767225600
grep -E '^x86_64-openwrt-linux-musl-gcc .* -c permit.c -o permit.o$' "$R/logs/compile.log" >test/permit.sh
for v in timer timerb;do
 s="$A/$v-src"
 if [ "$v" = timer ];then cp -a "$R"/src "$s";else cp -a src "$s";fi
 python3 mark.py "$s"
 mkdir -p "$A/$v" "$B/$v-c" "$B/$v-native"
 cp "$R"/native/* "$B/$v-native/"
 (cd "$B/$v-c";cp "$s"/package/src/* .;cp "$A"/test/{common.o,inventory.o} .;bash "$A"/test/permit.sh;bash "$A"/test/observe.sh
 x86_64-openwrt-linux-musl-strip --strip-unneeded -o "$B/$v-native/proxy_guard_observe.so" proxy_guard_observe.so)
 (cd "$s";export PG_SOURCE="$s";python3 -B tools/build_ipk.py --output "$A/$v" --arch x86_64 --native "$B/$v-native";python3 -B tools/test_sdk_staging.py --packages "$A/$v" --arch x86_64 --native "$B/$v-native")
 (cd "$v";sha256sum *.ipk | tee SHA256SUMS)
done
