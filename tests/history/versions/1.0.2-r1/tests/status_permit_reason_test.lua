assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
-- Exercise the full status projection without installing a firewall or starting services.
package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
local function copy(v)
    if type(v)~='table' then return v end
    local t={}
    for k,x in pairs(v) do t[k]=copy(x) end
    return t
end
for _,name in ipairs({'luci.jsonc','proxy-guard.settings','proxy-guard.clients','proxy-guard.journal'}) do
    package.loaded[name]={}
end
local worker=require 'proxy-guard.worker'
local saved={phase='blocked',reason='代理检测正常',updated_uptime=209,probe_budget=0,
    last_probe_ok=true,probe_running=true,last_probe_id=4,last_probe=204,last_success=204,
    blocked=true,permit={commit={checked_uptime=206,expires_uptime=240,result='applied'}}}
local path=os.getenv('PG_STATUS_CAPTURE_LUA')
if path then saved=assert(loadfile(path))() end
local healthy='代理检测正常'
local permit='等待新的联网许可'
local config,state,firewall,heartbeat,fast,window
local function reset()
    config={enabled=true,mode='guard',interfaces={'br-lan'},check_mode='public',heartbeat_enabled=true,
        exit_provider='public',public_hb_fail=2,api_enabled=true}
    state=copy(saved);state.config_stamp='test'
    firewall={exists=true,complete=true,alive={},remaining={},heartbeat_alive={['br-lan']=true},
        heartbeat_remaining={['br-lan']=18},api_blocked={},service_alive={['br-lan']=true},
        service_remaining={['br-lan']=6},time_alive=true,counters=state.permit.counters}
    heartbeat=copy(state.heartbeat or {enabled=true,allowed=true,phase='healthy',stale=false,last_ok=true})
    fast=nil
    window=copy(state.schedule or {clock_valid=true,active=false})
    config.schedule_enabled=window.enabled;config.schedule_start=window.start;config.schedule_end=window.finish
end
local core=require 'proxy-guard.core'
core.schedule=function() return copy(window) end
worker.devices=function() return {} end
package.loaded['proxy-guard.extensions']={
    heartbeat_state=function() return copy(heartbeat) end,
    api_summary=function() return {enabled=true,count=0} end
}
local function replace(name,fn)
    for i=1,100 do
        local key=debug.getupvalue(worker.status,i)
        assert(key,'missing status dependency '..name)
        if key==name then debug.setupvalue(worker.status,i,fn);return end
    end
end
replace('saved',function()return copy(state)end)
replace('config',function()return config end)
replace('policy_stamp',function()return 'test' end)
replace('table_state',function()return copy(firewall)end)
replace('now',function()return 211 end)
replace('uptime',function()return 211.2 end)
replace('decoded',function(p)
    if p:match('health%-result%.json$') then return copy(state.permit.commit) end
    if p:match('fast%.json$') then return copy(fast) end
end)
replace('update_guard_present',function()return false end)
replace('compatibility',function()return true end)
local count,failed=0,0
local function test(name,change,expected)
    reset();change()
    local v=worker.status(false,{},true)
    local reasons=table.concat(v.block_reasons,',')
    local ok=v.enforcement==expected[1] and v.phase==expected[2] and v.reason==expected[3] and reasons==expected[4]
        and v.last_probe_ok==state.last_probe_ok and v.probe_running==state.probe_running
        and (v.enforcement~='blocked' or v.blocked==true)
        and (v.enforcement~='unverified' or v.firewall_error=='规则、配置或运行状态尚未核验一致')
    count=count+1
    if not ok then failed=failed+1 end
    io.write(table.concat({ok and 'PASS' or 'FAIL',name,v.enforcement,v.phase,v.reason,reasons,
        tostring(v.last_probe_ok),tostring(v.probe_running)},'\t'),'\n')
end
local function nothing()end
test('recorded missing main permit during next probe',nothing,{'blocked','recovering',permit,'permit'})
test('healthy worker with absent main permit',function()state.phase='healthy' end,{'blocked','recovering',permit,'permit'})
test('previous successful probe with live permit',function()
    state.phase='healthy';firewall.alive['br-lan']=true;firewall.remaining['br-lan']=15
end,{'allowing','healthy',healthy,''})
test('API and missing main permit',function()firewall.api_blocked['br-lan']=true end,
    {'blocked','blocked','API 限时断网生效中','api,permit'})
test('scheduled window and API',function()
    config.schedule_enabled=true;config.schedule_start='01:00:00';config.schedule_end='01:01:00'
    window={active=true,clock_valid=true,timezone='UTC+00:00'};firewall.time_alive=false;firewall.api_blocked['br-lan']=true
end,{'blocked','scheduled','定时保护窗口 01:00:00–01:01:00（UTC+00:00），局域网和 DNS 保留','schedule,api'})
test('mismatched official exit',function()
    config.exit_check=true;heartbeat.allowed=false;heartbeat.exit_check={enabled=true,outcome='mismatch',ok=false}
end,{'blocked','blocked','出口 IPv4 与预期不符','exit_mismatch'})
test('official recovery already waiting',function()heartbeat.allowed=false end,
    {'blocked','blocked','官方 HTTPS 检测尚未确认恢复','permit'})
test('service startup still waiting',function()
    config.passwall_watch=true;firewall.service_alive={};fast={stamp='test',updated_uptime=211,phase='boot_wait',
        tcp=false,udp=true,dns=true,required={tcp=true,udp=true,dns=true},holding=true,gate_ok=true}
end,{'blocked','blocked','开机保护等待 TCP、UDP、DNS 全部运行','services'})
test('specific worker wait',function()state.phase='recovering';state.reason='等待代理启动' end,
    {'blocked','recovering','等待代理启动','permit'})
test('unverified rules',function()firewall.complete=false end,{'unverified','blocked',healthy,''})
assert(failed==0,failed..' of '..count..' protection status cases failed')
