#!/bin/sh
# Disconnected test guest only. Exercise the same kernel ABI as all three roles.
set -eu
test -f /etc/pgvm-fixture
test -f /.proxy-guard-test-root
test "$(uci get proxy_guard.main.enabled)" = 0
! /etc/init.d/proxy-guard running || exit 2
inventory="$(nft list tables)"
if printf '%s\n' "$inventory" | grep -qx 'table inet proxy_guard'; then exit 2; fi
nft create table inet proxy_guard
trap 'nft delete table inet proxy_guard' EXIT
for set in healthy_ifaces service_ifaces heartbeat_ifaces; do
    nft "add set inet proxy_guard $set { type ifname; flags timeout; }"
done
lua - <<'LUA'
local n=require 'proxy_guard_native'
local inventory,exists,handle=n.inventory(true)
local json=require 'luci.jsonc'
local function authoritative()
    local doc=json.parse(assert(n.nft_query('tables')))
    for _,item in ipairs(doc.nftables) do
        local t=item.table
        if t and t.family=='inet' and t.name=='proxy_guard' then return t.handle end
    end
end
assert(inventory and exists and handle and authoritative()==handle,'netlink table identity')
local flows=json.parse(assert(n.nft_query('flows')))
local offload=false
for _,item in ipairs(flows.nftables) do if item.flowtable then offload=true end end
assert(inventory.offload==offload and not inventory.update,'netlink flow inventory')
assert(not pcall(n.permit,false,{'lan0'},60))
-- fw4 can still be completing a reload on a just-booted guest.
-- Wait only for a busy lock. Run each transaction exactly once, with
-- argument checks inside the lock so a busy result cannot pass them.
local function transactions()
    assert(n.permit(false,{'test1','test-2','test.3','test_4','t5','6','7','abcdefghijklmno'},60))
    assert(n.permit(true,{'beat'},60))
    for _,bad in ipairs({{}, {'lan0',''}, {'x\0y'}, {'a b'}, {'xxxxxxxxxxxxxxxx'}, {'*'}, {'1','2','3','4','5','6','7','8','9'}}) do
        assert(not pcall(n.permit,false,bad,60))
    end
    for _,ttl in ipairs({0,-1,1.5,86401}) do
        assert(not pcall(n.permit,false,{'test1'},ttl))
    end
    return {ok=true}
end
local result=n.with_firewall(transactions)
for _=1,10 do
    if result~=nil then break end
    assert(os.execute('sleep 1')==0)
    result=n.with_firewall(transactions)
end
assert(result and result.ok,'fw4 lock unavailable for native permit tests')
assert(not pcall(n.permit,false,{'lan0'},60))
LUA
nft list set inet proxy_guard healthy_ifaces | grep -q '"abcdefghijklmno" timeout 1m'
nft list set inet proxy_guard heartbeat_ifaces | grep -q '"beat" timeout 1m'
ucode -e '
    let n=require("proxy_guard_observe"), names=["br-lan","lan.2"];
    assert(!n.service_permit([""],4,false));
    assert(!n.service_permit(["xx\x00yy"],4,false));
    assert(!n.service_permit(names,0,false));
    assert(!n.service_permit(names,30,true));
    assert(n.service_permit(names,90,false));
    assert(n.service_permit(names,60,true));
    assert(!n.service_permit(["br-lan","missing"],120,true));
'
# An aborted delete must restore every element with its original deadline.
nft list set inet proxy_guard service_ifaces | grep -q '"br-lan" timeout 1m'
nft list set inet proxy_guard service_ifaces | grep -q '"lan.2" timeout 1m'
if nft list set inet proxy_guard service_ifaces | grep -q '"missing"'; then exit 1; fi
ucode -e 'assert(require("proxy_guard_observe").service_permit(["test1"],1,false));'
sleep 2
ucode -e 'assert(!require("proxy_guard_observe").service_permit(["test1"],60,true));'
if nft list set inet proxy_guard service_ifaces | grep -q '"test1"'; then exit 1; fi
nft list set inet proxy_guard healthy_ifaces | grep -q '"test1"'
echo 'PASS atomic timed ifname grants, isolation, rollback, expiry and invalid arguments'

# Service revocation is idempotent and must leave independent leases intact.
ucode -e 'let n=require("proxy_guard_observe"); assert(n.service_permit(["br-lan"],60,false)); assert(n.service_revoke()); assert(n.service_revoke());'
! nft list set inet proxy_guard service_ifaces | grep -q '"br-lan"' || exit 1
nft list set inet proxy_guard heartbeat_ifaces | grep -q '"beat"'
echo 'PASS direct service revocation preserves heartbeat'
