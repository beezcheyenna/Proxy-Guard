#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /etc/pgvm-fixture && test -e /.proxy-guard-test-root || exit 77
test "$(uci get proxy_guard.main.enabled)" = 0
if nft list table inet proxy_guard_path >/dev/null 2>&1; then exit 70;fi
nft -f - <<'RULES'
create table inet proxy_guard_path
add set inet proxy_guard_path path_set_1 { type ipv4_addr; flags interval,timeout; }
add set inet proxy_guard_path path_set_2 { type ipv4_addr; flags interval,timeout; }
add element inet proxy_guard_path path_set_1 { 192.0.2.41,192.0.2.44 }
RULES
trap 'nft delete table inet proxy_guard_path' EXIT
ucode /mnt/qa/guest/mirror-check.uc
