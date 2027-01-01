[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
x86_64-openwrt-linux-musl-gcc  -D_GNU_SOURCE -DPG_VERSION='"2.1.0"' -std=gnu17 -fPIC -Wall -Wextra -Wformat=2 -ffunction-sections -fdata-sections -Os -pipe -fno-caller-saves -fno-plt -fhonour-copts -ffile-prefix-map=${PG_LAB_ROOT}/scratch/r6/sdk-24-x86_64/build_dir/target-x86_64_musl/luci-app-proxy-guard-2.1.0=luci-app-proxy-guard-2.1.0 -Wformat -Werror=format-security -fstack-protector -D_FORTIFY_SOURCE=1 -Wl,-z,now -Wl,-z,relro -I${PG_LAB_ROOT}/scratch/r6/sdk-24-x86_64/staging_dir/toolchain-x86_64_gcc-13.3.0_musl/usr/include -I${PG_LAB_ROOT}/scratch/r6/sdk-24-x86_64/staging_dir/toolchain-x86_64_gcc-13.3.0_musl/include -I${PG_LAB_ROOT}/scratch/r6/sdk-24-x86_64/staging_dir/toolchain-x86_64_gcc-13.3.0_musl/include/fortify -MMD -MP -c observe.c -o observe.o
x86_64-openwrt-linux-musl-gcc -Wl,--gc-sections,-z,relro,-z,now -L${PG_LAB_ROOT}/scratch/r6/sdk-24-x86_64/staging_dir/toolchain-x86_64_gcc-13.3.0_musl/usr/lib -L${PG_LAB_ROOT}/scratch/r6/sdk-24-x86_64/staging_dir/toolchain-x86_64_gcc-13.3.0_musl/lib -fuse-ld=bfd -znow -zrelro -Wl,-z,defs -shared -o proxy_guard_observe.so observe.o common.o permit.o inventory.o -lucode -pthread
