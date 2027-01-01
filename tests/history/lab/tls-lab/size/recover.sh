[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -ex
source ./env.sh
cd "$out/ssl"
make -j2 AR="${cross}gcc-ar" RANLIB="${cross}gcc-ranlib" build_libs
make -j2 AR="${cross}gcc-ar" RANLIB="${cross}gcc-ranlib" install_dev DESTDIR="$out/sys"
cd "$D"
bash compact-curl.sh "$a" compact >"$a-compact-curl.log" 2>&1
bash compact-link.sh "$a" compact >"$a-compact-link.log" 2>&1
bash finish.sh "$a" compact
bash runtime24.sh "$a" compact
