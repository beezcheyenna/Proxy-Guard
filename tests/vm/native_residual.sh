#!/bin/sh
# Only on disposable, isolated test routers.
set -eu
test -f /etc/pgvm-fixture && test -f /.proxy-guard-test-root || exit 1
test -z "$(ip route list default)"
test -z "$(ip -6 route list default)"
test "$(uci -q get proxy_guard.main.enabled)" = 0
/etc/init.d/proxy-guard stop
sleep 2
test ! -f /etc/proxy-guard/fw4-guard.nft
test ! -f /var/run/proxy-guard/update-guard.active
nft list tables | grep -q '^table inet proxy_guard' && exit 2
nft add table inet pg_unrelated
nft add table ip proxy_guard_path
snapshot() {
  ubus -S call proxy_guard status | python3 -c 'import json,sys;s=json.load(sys.stdin);print(sys.argv[1],s.get("enforcement"),s.get("firewall_present"),s.get("firewall_error"))' "$1" > /tmp/pg-residual-observation
  test -s /tmp/pg-residual-observation
  while IFS= read -r sample; do
    echo "$sample"
    case "$sample" in
      'clean off False '*|'recovered off False '*|'path unverified True '*|'both unverified True '*|'update unverified True '*|'main unverified True '*) ;;
      *) echo "Unexpected status for $1" >&2; exit 1;;
    esac
  done < /tmp/pg-residual-observation
}
snapshot clean
lua - <<'LUA'
package.path='/usr/lib/?.lua;'..package.path
local w=require 'proxy-guard.worker'
local n=require 'proxy_guard_native'
local count,lookups=0,0
local inventory=n.inventory
n.inventory=function(...) count=count+1;return inventory(...) end
local popen=io.popen
io.popen=function(cmd,...)
    if cmd:find('nft ',1,true) then lookups=lookups+1 end
    return popen(cmd,...)
end
for i=1,10 do assert(w.status().enforcement=='off') end
assert(count==10 and lookups==0,'every disabled read must use a fresh native inventory')
print('PASS disabled reads avoid external nft calls')
LUA
nft add table inet proxy_guard_path
nft 'add chain inet proxy_guard_path forward { type filter hook forward priority -9; policy accept; }'
nft 'add rule inet proxy_guard_path forward ip daddr 192.0.2.0/24 counter drop'
snapshot path
nft add table inet proxy_guard_update
snapshot both
nft delete table inet proxy_guard_path
snapshot update
nft delete table inet proxy_guard_update
nft add table inet proxy_guard
snapshot main
nft add table inet proxy_guard_path
nft add table inet proxy_guard_update
/etc/init.d/proxy-guard start
for n in $(seq 1 55);do
  nft list tables | grep -q '^table inet proxy_guard' || break
  sleep 1
done
nft list tables|grep -q '^table inet proxy_guard' && exit 3
nft list table inet pg_unrelated
nft list table ip proxy_guard_path
snapshot recovered
echo 'PASS cleanup preserves foreign tables'
