-- Retain the real tick, probe reducer and grant preconditions. All firewall,
-- clock, SOCKS, heartbeat and persistence inputs used here are deterministic.
package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
local core=require 'proxy-guard.core'
local raw={enabled='1',mode='guard'}
local config=core.config(raw)
local state,fast,hb,path_ok,up,revokes,grants,web_checks
local fw={complete=true,exists=true,path_tracked=true,epoch='epoch',instance=77,alive={['br-lan']=true}}
local requested,planned
for _,name in ipairs({'luci.jsonc','proxy-guard.clients','proxy-guard.journal'}) do package.loaded[name]={} end
package.loaded['proxy-guard.settings']={proxy=function()return raw end}
package.loaded['proxy-guard.passwall-path']={sync=function()return path_ok end}
package.loaded['proxy-guard.extensions']={heartbeat_state=function()return hb end,
    exit_result=function()return {enabled=false},true end}
local w=require 'proxy-guard.worker'
local session='monitor:1/heartbeat:1'
w.session=function()return session end
local function replace(fn,key,value)
    for i=1,100 do
        local actual,previous=debug.getupvalue(fn,i)
        assert(actual,'missing test boundary '..key)
        if actual==key then debug.setupvalue(fn,i,value);return previous end
    end
end
local function stub(k,v) return replace(w.tick,k,v) end
stub('now',function()return math.floor(up)end)
stub('uptime',function()return up end)
stub('config',function()return config end)
stub('saved',function()return state end)
local wakes,published_after,woken_after
stub('publish',function(_,s)state=s;published_after=s.passwall_probe_after end)
stub('write',function(path)
    if path:match('/pw%-heartbeat%-wake$') then
        wakes=wakes+1;woken_after=published_after
    end
end)
stub('read',function()end)
stub('decoded',function(path)
    if path:match('health%-intent%.json$') then return requested end
    if path:match('firewall%.json$') then return {epoch='epoch'} end
end)
stub('compatibility',function()return true end)
stub('update_guard_present',function()return false end)
stub('persist_policy',function()end)
stub('revoke_health',function()revokes=revokes+1;return 'revoked'end)
stub('consider_grant',function(_,s)if s.evidence then grants=grants+1 end end)
local schedule_state=stub('schedule_state',function()return planned end)
stub('table_state',function()return fw end)
stub('policy_stamp',function()return 'policy'end)
stub('control_generation',function()return 'activation'end)
stub('sync_fast',function()return fast end)
local clock,pending_clock='clock',false
stub('clock_epoch',function()return clock,pending_clock end)
stub('event',function()end)
w.devices=function()return {}end
w.settle_probe_config=function()return true end
local native={https_batch=function(urls)
    local responses={}
    for i in ipairs(urls) do responses[i]={rc=0,code=204,milliseconds=1};web_checks=web_checks+1 end
    return responses
end}
package.loaded.proxy_guard_native=native
local function reset()
    config.passwall_path='dual';config.heartbeat_enabled=true;config.passwall_watch=true;config.boot_guard=true;config._client_profile=nil
    config.schedule_enabled=false;config.api_enabled=false;config.udp_check=false;config.exit_check=false
    config.sensitive_interval=1;config.lease_seconds=40;config._raw_stamp=w.raw_stamp(raw);config.interfaces={'br-lan'}
    config.targets={{host='test.invalid',url='https://test.invalid',code=204}};config.min_success=1
    config.recover_threshold=1;config.check_mode='public'
    up=100.5;revokes=0;grants=0;web_checks=0;path_ok=false;requested=nil;planned=nil
    wakes=0;published_after=nil;woken_after=nil
    state={native_session=session,phase='healthy',blocked=false,config_stamp='policy',last_probe_id=10,last_probe=96,last_probe_ok=true,
        last_success=96,last_success_at=1000,successes=1,failures=0,next_probe=125,heartbeat_probe_seen=96,
        evidence={probe=10},schedule_prearmed=1000}
    fast={phase='normal',holding=false,trip=2,generation='watcher',probe_after=40}
    fw.alive={['br-lan']=true}
    hb={enabled=true,allowed=true,phase='healthy',last_ok=true,checked_uptime=100.1,started_uptime=99.9,
        last_success_uptime=100.1,exit_check={enabled=false},checked_at=1000}
end
local tests,failed=0,0
local function check(condition,label)
    tests=tests+1;if not condition then failed=failed+1 end
    print((condition and 'PASS ' or 'FAIL ')..label)
end
do
    local path=package.loaded['proxy-guard.passwall-path']
    local original=path.sync
    path.sync=function(_,_,t,_,_,since)
        if since and t-since<4 then return false,nil,since end
        return false
    end
    reset();state.control_generation='activation';w.tick(false)
    check(not state.blocked and revokes==0 and grants==0 and state.passwall_elements_since==100,
        'active membership sync neither grants nor revokes')
    up=103.9;w.tick(false)
    check(state.passwall_elements_since==100 and revokes==0 and grants==0,
        'another pending tick cannot move the deadline')
    up=104;w.tick(false)
    check(state.blocked and revokes==1 and grants==0 and state.passwall_path_pending and not state.passwall_elements_since,
        'writer timeout withdraws the permit and requires a new audit')
    reset();state.control_generation='old';w.tick(false)
    check(state.blocked and revokes==1,'membership wait cannot cross a control generation')
    reset();state.control_generation='activation';state.blocked=true;state.phase='recovering';w.tick(false)
    check(state.blocked and revokes==1 and grants==0,'a recovering session cannot use the pending writer')
    reset();state.control_generation='activation';w.tick(false)
    path.sync=original;path_ok=true;up=101.3;w.tick(false)
    check(not state.blocked and not state.passwall_elements_since and revokes==0,
        'committed membership change ends the wait without a recovery cycle')
end
reset();w.tick(false)
check(state.phase=='recovering' and state.blocked and state.passwall_path_pending and revokes==1,'rule-only audit revokes without claiming a network fault')
check(state.probe_waiting=='path' and state.reason=='等待防火墙规则核验','rule wait names firewall verification while services remain available')
check(wakes==0,'a pending rule audit cannot request a heartbeat')
check(state.last_probe_ok and state.last_probe==96 and state.last_probe_id==10,'no artificial failed probe')
check(state.evidence==nil and not state.schedule_prearmed and state.successes==0 and grants==0,'old and pre-armed evidence retired')
requested={allow=true,native_session=session,raw_stamp=config._raw_stamp,control='activation',clock='clock',stamp='policy',probe=10,expires=140}
local gate=w.health_gate()
check(gate.result=='cancelled','a previously queued grant cannot convert pending path audit into allow')
requested=nil;path_ok=true;up=102.75;hb.started_uptime=102.4;hb.checked_uptime=102.7
w.tick(false)
check(state.blocked and not state.passwall_path_pending and state.passwall_probe_after==102.75 and state.last_probe_id==10 and grants==0,
    'successful heartbeat begun before verified rule snapshot cannot reopen')
check(state.reason=='等待新的联网许可','verified rules now show fresh access permit pending')
check(wakes==1 and woken_after==102.75,'the new evidence boundary is published before the wake')
up=103;hb.checked_uptime=102.9;w.tick(false)
check(wakes==1 and state.blocked and not state.evidence and grants==0,
    'an in-flight success neither reopens nor resends the wake on the next tick')
requested={allow=true,native_session=session,raw_stamp=config._raw_stamp,control='activation',clock='clock',stamp='policy',probe=10,expires=140}
gate=w.health_gate()
check(gate.result=='cancelled','a retired grant cannot reopen during fresh-proof wait')
requested=nil;up=105.1;hb.started_uptime=103.2;hb.checked_uptime=104.5;hb.last_success_uptime=104.5
w.tick(false)
check(state.phase=='healthy' and not state.blocked and not state.passwall_probe_after and state.last_probe_id==11 and grants==1,
    'verified rules plus new successful SOCKS observation can reopen')
reset();path_ok=true;config.resume_guard=true;fw.resume_alive=true;state.evidence=nil
clock='resume:100000:test';pending_clock=true
w.tick(false)
check(state.last_probe_id==10 and grants==0,'a pending sleep revocation cannot qualify a probe')
pending_clock=false;w.tick(false)
check(state.last_probe_id==10 and grants==0,'HTTPS started before resume cannot open the gate even if it finished later')
up=102;hb.started_uptime=100.2;hb.checked_uptime=101;hb.last_success_uptime=101
w.tick(false)
check(state.last_probe_id==11 and grants==1 and state.evidence.clock==clock,'a fresh post-resume HTTPS proof qualifies')
config.resume_guard=nil;fw.resume_alive=nil;clock='clock'
reset();config._client_profile={json_core=true,available=false};w.tick(false)
check(state.reason=='等待客户端本轮启动及已配置服务恢复','missing proxy runtime retains its service-specific reason')
reset();state.phase='blocked';state.blocked=true;state.last_probe_ok=false;state.reason='confirmed proxy outage';w.tick(false)
check(state.phase=='blocked' and state.reason=='confirmed proxy outage' and not state.last_probe_ok,'existing genuine outage survives concurrent audit')
path_ok=true;up=102;hb.checked_uptime=96;w.tick(false)
check(state.phase=='blocked' and state.reason=='confirmed proxy outage','completed rule verification preserves a known fault reason')
check(wakes==0,'a known outage keeps its original recovery schedule')
reset();w.tick(false);path_ok=true;up=104;hb.last_ok=false;hb.allowed=false;hb.phase='blocked';hb.checked_uptime=103;hb.started_uptime=102
w.tick(false)
check(state.phase=='blocked' and state.blocked and not state.last_probe_ok and not state.evidence and grants==0,'a real new failed heartbeat still blocks')
reset();config.heartbeat_enabled=false;config.check_mode='web';w.tick(false)
check(web_checks==0 and state.blocked,'third-party HTTPS waits for verified rules')
up=104.6;path_ok=true;w.tick(false)
check(web_checks==1 and state.last_probe_ok and not state.blocked and state.last_probe_id==11 and grants==1,'third-party mode actively probes after rules are verified')
check(wakes==0,'third-party mode does not wake the official heartbeat')
-- A first failed round may leave the phase unchanged. Diagnostics must
-- distinguish a UDP timeout from a skipped UDP test without enabling debug.
reset();config.heartbeat_enabled=false;config.check_mode='web';config.udp_check=true;path_ok=true
state.phase='blocked';state.blocked=true;state.evidence=nil;state.next_probe=0;state.last_probe=0
local details={}
local original_udp,original_https=package.loaded['proxy-guard.udp'],native.https_batch
package.loaded['proxy-guard.udp']={probe=function()
    return {enabled=true,ok=false,code='udp_reply',timed_out=true,milliseconds=2000}
end}
stub('event',function(_,_,name,message,record)
    if name=='probe' then details[#details+1]={text=message,record=record} end
end)
w.tick(false)
check(#details==1 and details[1].record.udp_timeout and details[1].record.udp_ms==2000 and
    details[1].text:find('UDP: timeout, udp_reply, 2000ms',1,true),'first UDP failure has timing and stage at default verbosity')
up=up+5;state.next_probe=0;w.tick(false)
check(#details==1 and state.last_probe_id==12,'repeated identical failures are rate limited')
native.https_batch=function()return {{rc=28,code=0,milliseconds=2000}} end
up=up+5;state.next_probe=0;w.tick(false)
check(#details==2 and details[2].record.udp_skipped and details[2].text:find('curl=28',1,true),
    'a different failure is reported immediately with the skipped UDP check')
stub('event',function()end)
package.loaded['proxy-guard.udp'],native.https_batch=original_udp,original_https
reset();path_ok=true;fw.alive={};state.evidence=nil;state.applied_expires=99;hb.checked_uptime=96
w.tick(false)
check(state.phase=='blocked' and state.blocked,'real kernel health lease expiry still enters blocked phase')
reset();w.tick(false);path_ok=true;up=110.5;w.tick(false)
up=112;hb.last_ok=true;hb.checked_uptime=111.5;hb.started_uptime=nil;w.tick(false)
check(state.blocked and state.last_probe_id==10 and state.passwall_probe_after==110.5 and grants==0,
    'missing start time cannot qualify official proof after a rule hold')
reset();w.tick(false);path_ok=true;up=105.6;w.tick(false)
-- An accepted preflight can qualify the future recovery while the scheduled block stays active.
local real_schedule=core.schedule
planned={clock_valid=true,active=true,preflight=true,next_start=2000,last_start=800}
core.schedule=function()return planned end
up=108;hb.checked_uptime=107.5;hb.started_uptime=106.2;hb.last_success_uptime=107.5
w.tick(false)
check(state.blocked and not state.passwall_probe_after and state.evidence and state.evidence.prearm and grants==1,
    'a fresh scheduled preflight clears only the completed rule recheck')
assert(failed==0,failed..' of '..tests..' failed')
-- Keep the real wait-path decision; only the local filesystem query and
-- revocation writer are fixtures. Every uncertain case must use the writer.
reset()
local fs=require('nixio.fs')
local original_lstat=fs.lstat
local missing=require('nixio').const.ENOENT
local present,errno=false,missing
fs.lstat=function(path,...)
    if path:match('/health%-intent%.json$') then
        if present then return {type='reg'} end
        return nil,errno
    end
    return original_lstat(path,...)
end
stub('revoke_health',function(s)
    revokes=revokes+1
    s.lease_write={revocation=true,result='revoked'}
    return 'revoked'
end)
fw.alive={}
w.tick(false)
check(revokes==1,'the first path change always submits a real revocation')
state.control_generation='activation';state.fast_config={policy_epoch='epoch',policy_instance=77}
w.tick(false)
check(revokes==1,'same verified empty kernel hold does not launch a second writer')
present=true;w.tick(false);present=false
check(revokes==2,'an outstanding intent must be synchronously revoked or superseded')
errno=13;w.tick(false);errno=missing
check(revokes==3,'an unreadable intent retains the conservative revocation')
fw.alive={['br-lan']=true};w.tick(false);fw.alive={}
check(revokes==4,'a live element always needs a real revocation')
state.fast_config.policy_instance=99;w.tick(false);state.fast_config.policy_instance=77
check(revokes==5,'replacement table identity must be checked by the writer')
state.control_generation='new-control';w.tick(false);state.control_generation='activation'
check(revokes==6,'a different control generation must be checked by the writer')
state.lease_write.result='busy';w.tick(false)
check(revokes==7,'a busy previous revocation remains pending')
fs.lstat=original_lstat
-- The nft read may precede the end while the worker decision follows it.
do
    stub('schedule_state',schedule_state)
    core.schedule=real_schedule
    package.loaded['proxy-guard.extensions'].exit_mismatch_pending=function()return false end
    local finish=1792108800-28800+6*3600+50
    local wall,original_time,original_remove=finish,os.time,os.remove
    os.time=function()return wall end
    os.remove=function(p)assert(p:match('/schedule%-poll$'))end
    stub('read',function(p)if p:match('/schedule%-poll$') then return '1' end end)
    stub('decoded',function(p)
        if p:match('/fast%.json$') then return fast end
        if p:match('/firewall%.json$') then return {epoch=fw.epoch} end
        if p:match('/health%-intent%.json$') then return requested end
    end)
    package.loaded['proxy-guard.passwall-path'].sync=function(_,_,t,_,_,since)
        if path_ok then return true end
        if since and t-since<4 then return false,nil,since end
        return false
    end
    local function armed()
        reset()
        wall=finish;path_ok=true
        config.schedule_enabled=true;config.schedule_duration=52;config.schedule_start_seconds=21598
        config.schedule_offset_seconds=28800;config.schedule_weekdays={1,2,3,4,5,6,7}
        local next_start=finish-52+86400
        state.phase='scheduled';state.blocked=true;state.control_generation='activation'
        state.schedule_waiting=true;state.schedule_wall=wall-1;state.schedule_uptime=99
        state.schedule_cycle=finish-52;state.clock_epoch=clock;state.schedule_prearmed=next_start
        state.time_slot={first=finish,last=next_start}
        state.evidence={allow=true,prearm=true,probe=10,expires=120,started=96,clock=clock,raw_stamp=config._raw_stamp,
            epoch=fw.epoch,instance=fw.instance,control='activation',native_session=session,
            fast_generation=fast.generation,trip=fast.trip,next_start=next_start}
        fast.stamp='policy';fast.updated_uptime=100
        fw.time_alive=false;fw.time_slot={finish,next_start};fw.sampled_uptime=99.9
        fw.remaining={['br-lan']=18};fw.heartbeat_remaining={['br-lan']=12}
    end
    armed();w.tick(false)
    check(not state.blocked and state.schedule_release==1 and fw.time_alive and revokes==0 and grants==0,
        'an installed calendar slot becomes live without a withdrawal or a new grant')
    armed();path_ok=false;wall=finish-1;w.tick(false)
    check(state.blocked and state.schedule_waiting and state.passwall_elements_since==100 and revokes==0 and grants==0,
        'a direct element change leaves the preflight closed until the original start')
    up=101.2;wall=finish;w.tick(false)
    check(state.passwall_elements_since==100 and state.schedule_prearmed and revokes==0 and grants==0,
        'crossing the boundary cannot restart the wait or renew the preflight')
    path_ok=true;up=101.5;w.tick(false)
    check(not state.blocked and state.schedule_release==1 and revokes==0 and grants==0,
        'synchronized membership consumes a verified preflight exactly once')
    armed();path_ok=false;state.passwall_elements_since=96;w.tick(false)
    check(state.blocked and revokes==1 and state.passwall_path_pending,'the four second limit still revokes a preflight')
    for label,invalidate in pairs({
        slot=function()fw.time_slot[1]=finish-1 end,
        expiry=function()fw.remaining['br-lan']=0 end,
        service=function()fast.holding=true end,
        heartbeat=function()hb.last_ok=false end,
        proof=function()state.evidence.expires=100 end,
        clock=function()state.schedule_wall=finish-20 end,
        rules=function()state.evidence.epoch='previous' end
    }) do
        armed();path_ok=false;invalidate();w.tick(false)
        check(revokes==1 and state.blocked and grants==0,'unverified preflight cannot defer: '..label)
    end
    os.time=original_time;os.remove=original_remove
end
assert(failed==0,failed..' of '..tests..' failed')
print('PASS '..tests..' rule-reload cases')
