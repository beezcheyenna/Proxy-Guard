[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
export STAGING_DIR=$(echo "$W"/sdk-24-x86_64/staging_dir/target-*)
"$W"/sdk-24-x86_64/staging_dir/toolchain-*/bin/*-musl-gcc -std=gnu17 -Wall -Wextra -Werror -O2 -o watch-fast watch-fast.c 
sha256sum watch-fast watch-fast.c
