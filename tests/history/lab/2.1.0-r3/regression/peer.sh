[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
python3 -B src/tests/mihomo_metadata_test.py
for flags in "" "-fsanitize=address,undefined -fno-sanitize-recover=all";do
 gcc -D_GNU_SOURCE -std=gnu17 -Wall -Wextra -Werror -g -O1 $flags -ffunction-sections -fdata-sections -I/usr/include/lua5.1 -Wl,--gc-sections src/tests/native_peer_test.c -o scratch/peer
 ASAN_OPTIONS=detect_leaks=1 timeout 18 scratch/peer
done
