[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
D=${PG_LAB_ROOT}/projects/tls-size
B=${PG_LAB_ROOT}/tmp/lab-base/builds
export HOME=$D/home TMPDIR=$D/tmp LC_ALL=C
a=$1; v=$2
if [ "$a" = x86 ]; then sdk=25-x86-64; arch=x86_64; target=linux-x86_64; cpu=-march=x86-64; else sdk=25-rockchip-armv8; arch=aarch64; target=linux-aarch64; cpu=-mcpu=cortex-a72; fi
T=$(echo "$B"/"$sdk"/staging_dir/toolchain-*)
export STAGING_DIR=$D/stage/$a PATH=$T/bin:/usr/bin:/bin
mkdir -p "$STAGING_DIR"
cross=$arch-openwrt-linux-musl-
out=$D/$a/$v
mkdir -p "$out"
flags="$cpu -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2"
ldflags="-Wl,-z,now,-z,relro"
if [ "$v" = full ]; then flags="-O2 $flags"; else flags="-Os $flags -ffunction-sections -fdata-sections"; ldflags="$ldflags -Wl,--gc-sections"; fi
