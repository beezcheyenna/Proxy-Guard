[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
b="$W/builds/25-x86-64/staging_dir/host/bin/apk"
"$b" --root "$W/cache/fetch25" --arch aarch64_generic --no-cache fetch --output "$W/cache/arm25" lua liblua5.1.5 libcurl4 libnghttp2-14 libuci-lua luci-lib-jsonc luci-lib-nixio
