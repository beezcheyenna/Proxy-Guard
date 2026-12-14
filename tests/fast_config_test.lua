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
for _,name in ipairs({'proxy-guard.settings','proxy-guard.clients','proxy-guard.passwall-path','proxy-guard.journal'}) do
    package.loaded[name]={}
end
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
print('PASS 7 fast-config publish wiring assertions')
