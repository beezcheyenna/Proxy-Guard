#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
export PG_SOURCE="$PWD" LUA_PATH="$PWD/package/root/usr/lib/?.lua;;" LUA_CPATH="$PWD/?.so;;"
date -u
uname -srmo
pkg-config --modversion lua5.1 libcurl json-c
sha256sum package/src/net*.c package/src/net.h package/src/native.c package/src/common.c package/src/pg.h package/src/Makefile package/root/usr/lib/proxy-guard/{core,worker,extensions,udp,native-net}.lua tests/*.lua tests/*.py >source-checksums.txt
cat source-checksums.txt
for f in package/root/usr/lib/proxy-guard/*.lua tests/*.lua; do luac5.1 -p "$f"; done
python3 -B - <<'PY'
from pathlib import Path
import ast,subprocess
for file in Path('tests').glob('*.py'):
 t=ast.parse(file.read_text())
 for item in ast.walk(t):
  if isinstance(item,ast.Assign) and isinstance(item.targets[0],ast.Name) and item.targets[0].id in ('WORKER','lua') and isinstance(item.value,ast.Constant):
   subprocess.run(['luac5.1','-p','-'], input=item.value.value, text=True, check=True)
print('PASS Python and Lua syntax including embedded VM scripts')
PY
make -B -C package/src proxy_guard_native.so CFLAGS="-O2 -Werror $(pkg-config --cflags lua5.1 libcurl json-c)" LUA_LIB=-llua5.1
sha256sum package/src/proxy_guard_native.so
printf '\nUsing the release-target build and local nixio stubs for Lua tests\n'
for f in tests/*.lua; do LUA_CPATH="$PWD/package/src/?.so;;" lua5.1 -l unit_stubs "$f"; done
LUA_CPATH="$PWD/package/src/?.so;;" python3 -B tests/net_loopback.py
printf '\nTesting private JSON credentials in an isolated temporary runtime\n'
cc -D_GNU_SOURCE -O2 -g -std=c11 -fPIC -Wall -Wextra -Werror -Wformat=2 -Wshadow -Ipackage/src $(pkg-config --cflags lua5.1 libcurl json-c) -DPG_NET_RUNTIME='"'"$PWD"'"' -shared -Wl,-z,defs -o proxy_guard_native.so -DPG_VERSION='"2.0.0"' package/src/native.c package/src/common.c package/src/net*.c $(pkg-config --libs lua5.1 libcurl json-c)
PG_TEST_NET_RUNTIME=$PWD python3 -B tests/net_loopback.py
printf '\nTesting ASan and UBSan instrumented module and Lua runner\n'
cc -D_GNU_SOURCE -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -g -std=c11 -fPIC -Wall -Wextra -Werror -Wformat=2 -Wshadow -Ipackage/src $(pkg-config --cflags lua5.1 libcurl json-c) -DPG_NET_RUNTIME='"'"$PWD"'"' -shared -Wl,-z,defs -o san/proxy_guard_native.so -DPG_VERSION='"2.0.0"' package/src/native.c package/src/common.c package/src/net*.c $(pkg-config --libs lua5.1 libcurl json-c)
(export LUA="$PWD/san/lua" LUA_CPATH="$PWD/san/?.so;;" ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
PG_TEST_NET_RUNTIME=$PWD python3 -B tests/net_loopback.py
san/lua <san/corpus.lua)
PYTHONPATH=tests python3 -B check_descriptors.py
date -u
printf '\nPASS local network module tests\n'
