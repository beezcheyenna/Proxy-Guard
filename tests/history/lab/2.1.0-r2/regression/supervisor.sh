[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for flags in "" "-fsanitize=address,undefined -fno-sanitize-recover=all";do
 gcc -D_GNU_SOURCE -DPG_VERSION='"2.1.0"' -std=gnu17 -Wall -Wextra -Werror -g -O1 $flags -ffunction-sections -fdata-sections -I/usr/include/lua5.1 -Wl,--gc-sections src/tests/native_supervision_test.c src/package/src/common.c -o scratch/retire
 ASAN_OPTIONS=detect_leaks=1 timeout 20 scratch/retire
done
