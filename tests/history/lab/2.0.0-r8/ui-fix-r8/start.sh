#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
cd "$(dirname "$0")"
export GROUP7="$1-$2-$3-${4:-a}" CAP7=8 FIXREV=$1
( set -C; : > "logs/$GROUP7.log" )
exec >>"logs/$GROUP7.log" 2>&1
case "$2" in
 ops) args="pwxr ui-current";;
 tabs) args="none ui-edge";;
 grid) args="none ui-grid zh-CN fa-IR ru-RU ja-JP en-US";;
 raw) args="none ui-all";;
 *) args="none ui-grid";;
esac
(cd "$FIXREV"; sha256sum -c "../checks/$FIXREV.sha256")
date -u
exec python3 -Bu "scripts/$2/runner.py" "$3" $args
