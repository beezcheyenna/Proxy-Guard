[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for variant in normal sanitized;do
 opts=''
 if [ "$variant" = sanitized ];then opts='-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer';fi
 gcc -D_GNU_SOURCE -std=gnu17 -g -O1 -Wall -Wextra -Werror $opts -o "scratch/ack-$variant" src/tests/native_ack_test.c src/package/src/common.c
 ASAN_OPTIONS=detect_leaks=1 timeout 15 "scratch/ack-$variant"
done
