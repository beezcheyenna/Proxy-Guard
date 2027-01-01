[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
python3 -B scratch/isolated-signal.py
for flags in "" "-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer";do
 gcc -D_GNU_SOURCE -std=gnu17 -g -O1 -Wall -Wextra -Werror -Wno-unused-function -Wno-unused-variable $flags -pthread -Isrc/package/src scratch/pending.c src/package/src/common.c -o scratch/signal-only
 ASAN_OPTIONS=detect_leaks=1 timeout 35 scratch/signal-only
done
