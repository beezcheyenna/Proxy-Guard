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
    state=copy(saved);state.config_stamp='test';state.check_mode=config.check_mode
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
reset()
config.udp_check=true;state.udp_probe=nil
local current=worker.status(false,{},true)
assert(current.package_release==core.PACKAGE_RELEASE and current.version==core.VERSION)
assert(current.udp_probe.enabled and current.udp_probe.ok==nil)
state.udp_probe={enabled=true,ok=true}
assert(worker.status(false,{},true).udp_probe.ok==true)
config.ipv6_protect=true;config.ipv6_scope_mode='detected';state.ipv6_scope={state='changed'}
assert(worker.status(false,{},true).ipv6_scope.state=='changed')
state.config_stamp='old'
assert(worker.status(false,{},true).ipv6_scope.state=='unavailable')
config.ipv6_scope_mode='manual'
assert(worker.status(false,{},true).ipv6_scope==nil)
assert(worker.status(false,{},true).udp_probe.ok==nil)
state.config_stamp='test';state.check_mode='web'
assert(worker.status(false,{},true).udp_probe.ok==nil)
config.udp_check=false
assert(not worker.status(false,{},true).udp_probe.enabled)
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
-- A LuCI poll can see the new mode before the worker publishes its first
-- result for that configuration. Only carry history within the active mode.
reset()
state.check_mode='web';state.config_stamp='previous'
state.last_https_at=1000;state.last_https_ok=false;state.last_connectivity_ok=false
heartbeat={enabled=true,allowed=false,stale=true,phase='waiting'}
local switching=worker.status(false,{},true)
assert(switching.check_mode=='public' and not switching.last_https_at and switching.last_https_ok==nil,
    'a previous web check cannot become an official result')
state.check_mode='public';state.config_stamp='test'
local unchanged=worker.status(false,{},true)
assert(unchanged.last_https_at==1000 and unchanged.last_https_ok==false,
    'waiting for the next public sample retains the completed failure')
print('PASS official history stays with its active configuration')
reset()
config.check_mode='web';config.heartbeat_enabled=false
heartbeat={enabled=false,allowed=true}
state.last_probe_at=1001;state.last_probe_ok=false;state.last_connectivity_ok=false
state.probes={{host='previous',ok=false}}
for _,case in ipairs({{'public','previous'},{'public','test'},{'web','previous'}}) do
    state.check_mode=case[1];state.config_stamp=case[2]
    local pending=worker.status(false,{},true)
    assert(pending.check_mode=='web' and not pending.last_probe_at and pending.last_probe_ok==nil and
        pending.last_connectivity_ok==nil and not pending.probes,'a new web configuration must start with no result')
end
state.check_mode='web';state.config_stamp='test'
local web=worker.status(false,{},true)
assert(web.last_probe_at==1001 and web.last_probe_ok==false and web.last_connectivity_ok==false and
    web.probes[1].host=='previous','same web configuration keeps a completed failure')
print('PASS third-party history stays with its active configuration')
-- The worker can still be publishing the revocation when the RPC reads
-- an older open kernel lease. It must not present that lease as ready.
do
    reset()
    local path=require 'proxy-guard.passwall-path'
    local original=path.scope_current
    config.passwall_path='pw2-dual'
    state.phase='healthy';state.reason=healthy;state.blocked=false
    firewall.alive['br-lan']=true;firewall.remaining['br-lan']=15
    path.scope_current=function() return false end
    local v=worker.status(false,{},true)
    assert(v.enforcement=='unverified' and v.phase=='recovering' and not v.permit.verified)
    path.scope_current=function() return true end
    state.passwall_path_pending=true
    assert(worker.status(false,{},true).enforcement=='unverified')
    state.passwall_path_pending=nil;state.passwall_probe_after=210
    assert(worker.status(false,{},true).enforcement=='unverified')
    state.passwall_probe_after=nil
    assert(worker.status(false,{},true).enforcement=='allowing')
    path.scope_current=original
    print('PASS scope changes require path verification and a fresh probe before reporting ready')
end
local function nothing()end
local function outside_window()
    config.schedule_enabled=true;config.schedule_start='05:59:58';config.schedule_end='06:00:50'
    window={active=false,clock_valid=true,timezone='UTC+08:00'};firewall.time_alive=false
end
local function rule_wait()
    outside_window()
    state.phase='recovering';state.reason='等待防火墙规则核验'
    state.passwall_path_pending=true;state.probe_waiting='path';state.probe_running=false
end
test('PassWall rule wait outside the scheduled window',rule_wait,
    {'blocked','recovering','等待防火墙规则核验','passwall_path'})
test('PassWall rule wait while rechecking',function()rule_wait();state.schedule_recheck=true end,
    {'blocked','recovering','等待防火墙规则核验','passwall_path'})
test('API and PassWall rule wait',function()rule_wait();firewall.api_blocked['br-lan']=true end,
    {'blocked','blocked','API 限时断网生效中','passwall_path,api'})
test('active schedule overrides rule wait',function()rule_wait();window.active=true end,
    {'blocked','scheduled','定时保护窗口 05:59:58–06:00:50（UTC+08:00），局域网和 DNS 保留','schedule'})
test('fresh startup without time permit',outside_window,{'blocked','recovering',permit,'permit'})
test('actual post-window confirmation',function()
    outside_window();state.schedule_recheck=true;state.phase='recovering';state.reason='定时窗口已结束，等待新探测通过'
end,{'blocked','recovering','定时窗口已结束，等待新探测通过','schedule_confirmation'})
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
