[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
w=$(cat logs/work);root=$PWD
t=$(mktemp -d "$w/channel.XXXXXX")
for flags in "" "-fsanitize=address,undefined -fno-sanitize-recover=all";do
 gcc -D_GNU_SOURCE -DPG_VERSION='"2.1.0"' -std=gnu17 -Wall -Wextra -Werror -g -O1 $flags -ffunction-sections -fdata-sections -I/usr/include/lua5.1 -Wl,--gc-sections -Wl,--wrap=socket,--wrap=getsockopt -Wno-unused-parameter scratch/check-queries.c src/package/src/{common,permit,inventory}.c -llua5.1 -ldl -o "$t/check"
 (cd "$t";ASAN_OPTIONS=detect_leaks=1 timeout 24 ./check)
done
