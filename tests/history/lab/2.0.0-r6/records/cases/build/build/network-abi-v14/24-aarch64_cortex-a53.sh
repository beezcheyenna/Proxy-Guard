#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd "$target"
unset LUA_INIT
exec "$emu" -cpu "$model" -L "$target" -E LD_LIBRARY_PATH=/lib:/usr/lib -E "LUA_PATH=/usr/lib/?.lua;/usr/lib/lua/?.lua;/usr/lib/lua/?/init.lua" -E "LUA_CPATH=/usr/lib/lua/?.so" ./usr/bin/lua "$@"
