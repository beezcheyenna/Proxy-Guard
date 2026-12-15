-- Regression: the fast watcher must receive the configured bounded hold.
-- This exercises the production publish path, not synthetic fast-state input.
package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
local ok,json=pcall(require,'luci.jsonc')
if not ok then
    local cjson=require 'cjson'
    json={parse=cjson.decode,stringify=cjson.encode}
    package.loaded['luci.jsonc']=json
end
local core=require 'proxy-guard.core'
for _,name in ipairs({'proxy-guard.settings','proxy-guard.passwall-path','proxy-guard.journal'}) do
    package.loaded[name]={}
end
package.loaded['proxy-guard.clients']={
    resolve=function(client)
        return {client=client or 'passwall',requested=client or 'passwall',available=true,
            socks_port=1070,installed={},required={},checks={},dns_mode='dnsmasq'}
    end,
    profile_matches=function() return false end,
    bind=function(c) return c end
}
package.loaded['proxy-guard.extensions']={
    heartbeat_state=function() return {} end,
    api_summary=function() return {} end
}
local worker=require 'proxy-guard.worker'
local publish
for i=1,100 do
    local name,value=debug.getupvalue(worker.tick,i)
    if not name then break end
    if name=='publish' then publish=value;break end
end
assert(publish,'worker.tick publish upvalue is available')
local captured
local replaced=false
for i=1,100 do
    local name=debug.getupvalue(publish,i)
    if not name then break end
    if name=='write' then
        assert(debug.setupvalue(publish,i,function(path,content)
            if path=='/var/run/proxy-guard/status.json' then captured=json.parse(content) end
        end))
        replaced=true
        break
    end
end
assert(replaced,'publish write upvalue is replaceable')
local function published(raw)
    captured=nil
    local c=core.config(raw)
    local s={config_stamp='fast-config-test'}
    publish(c,s)
    assert(captured and captured.fast_config,'publish emitted status with fast_config')
    return captured.fast_config
end
local enabled=published({enabled='1',mode='monitor',fast_hold_enabled='1',fast_hold_seconds='37'})
assert(enabled.hold_enabled==true,'UCI/core opt-in reaches the fast watcher')
assert(enabled.hold_seconds==37,'configured hold duration reaches the fast watcher')
local disabled=published({enabled='1',mode='monitor'})
assert(disabled.hold_enabled==false,'bounded hold remains opt-in by default')
assert(disabled.hold_seconds==300,'default hold duration reaches the fast watcher')
local explicit=published({enabled='1',mode='monitor',fast_hold_enabled='0',fast_hold_seconds='45'})
assert(explicit.hold_enabled==false,'explicit opt-out is preserved')
assert(explicit.hold_seconds==45,'duration remains published while disabled')
local base=core.config({enabled='1',mode='guard',fast_hold_enabled='0',fast_hold_seconds='300'})
local tuned=core.config({enabled='1',mode='guard',fast_hold_enabled='1',fast_hold_seconds='37'})
assert(worker.policy_stamp(base,{})==worker.policy_stamp(tuned,{}),
    'bounded-hold tuning does not replace the firewall policy')
local direct_default=published({enabled='1',mode='guard',passwall_watch='1'})
assert(direct_default.passwall_direct_hold==false and direct_default.direct_hold==false,
    'direct-only outage hold remains opt-in')
captured=nil
local direct=core.config({enabled='1',mode='guard',passwall_watch='1',passwall_direct_hold='1'})
direct.passwall_path='dual'
publish(direct,{config_stamp='fast-config-test'})
assert(captured and captured.fast_config.passwall_direct_hold==true and captured.fast_config.direct_hold==true,
    'configured direct-only outage hold reaches the fast watcher with the PassWall path')
local direct_off=core.config({enabled='1',mode='guard',passwall_watch='1',passwall_direct_hold='0'})
local direct_on=core.config({enabled='1',mode='guard',passwall_watch='1',passwall_direct_hold='1'})
direct_off.passwall_path='dual';direct_on.passwall_path='dual'
assert(worker.policy_stamp(direct_off,{})==worker.policy_stamp(direct_on,{}),
    'direct-only hold is observation-only once its inert structures are installed')
print('PASS fast-config publish wiring assertions')
