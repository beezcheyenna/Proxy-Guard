[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
. "$N/src/cc-env"
for v in 8 7;do
 base="$R";[ "$v" = 7 ] && base="$R7"
 "$CC" -I"$base"/src/package/src $CFLAGS -DREV=$v -I"$STAGING_DIR"/usr/include -L"$STAGING_DIR"/usr/lib -o qbench/query$v qbench/test.c "$base"/src/package/src/common.c -pthread -llua
done
