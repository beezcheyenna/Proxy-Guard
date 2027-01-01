package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
local core=require 'proxy-guard.core'
local n=0
local function check(ok,name)assert(ok,name);n=n+1 end
local function cfg(change)
 local values={enabled='1',mode='guard'}
 for k,v in pairs(change or {})do values[k]=v end
 return core.config(values)
end
check(not core.config().api_enabled and core.config().check_mode=='public','official HTTPS is default; API is opt-in')
check(#cfg().targets==0 and not cfg().exit_check,'official mode never runs website probes or implicitly checks IP')
check(cfg().public_hb_url=='https://hb.pghb.app/','official mode uses the published endpoint')
for _,values in ipairs({
 {check_mode='cf'},{check_mode='both'},{api_enabled='yes'},{api_default_seconds=20,api_max_seconds=10},
 {public_hb_interval=0},{public_hb_timeout=16},{public_hb_fail=0},{public_hb_recover=11}
}) do check(not pcall(cfg,values),'reject malformed configuration') end
local c=cfg({api_enabled='1'});local d={['br-lan']={pending=true}}
local rules=core.rules(c,d);local bootstrap=core.bootstrap(c,d)
for _,name in ipairs({'heartbeat_ifaces','api_blocks'})do
 check(rules:find('set '..name,1,true),'native gate '..name)
 check(not bootstrap:find('flush set inet proxy_guard '..name,1,true),'fw4 preserves gate deadlines '..name)
end
for _,direction in ipairs({'iifname','oifname'})do
 check(rules:find(direction..' != @heartbeat_ifaces counter drop',1,true),'heartbeat is bidirectional')
 check(rules:find(direction..' @api_blocks counter drop',1,true),'API is bidirectional')
end
check(not core.rules(core.config({enabled='1',mode='guard',check_mode='web'}),d):find('heartbeat_ifaces',1,true),'no heartbeat gate in legacy web mode')
check(not core.rules(core.config({enabled='1',mode='guard'}),d):find('api_blocks',1,true),'no API gate when disabled')
local machine=require 'proxy-guard.supervision-state'
local obs={up=200,wall_time=1800000000,boot_id='fixture',started=0,main_updated=200,fast_updated=200,heartbeat_updated=0,heartbeat_errors=0}
local a=machine.step(c,nil,obs);a=machine.step(c,a,obs)
check(a.action=='restart' and a.reason=='heartbeat_monitor','a hung official monitor is supervised independently')
obs.heartbeat_updated=200;a=machine.step(c,nil,obs)
check(a.state=='healthy','HTTPS transport failure is not a process failure when its execution heartbeat is fresh')
obs.heartbeat_errors=3;a=machine.step(c,nil,obs);a=machine.step(c,a,obs)
check(a.action=='restart','repeated official monitor execution errors request recovery')
obs.heartbeat_errors=0;a=machine.step(c,{boot_id='fixture',heartbeat_enabled=false,state='healthy'},obs)
check(a.state=='starting','enabling the official mode later receives an activation grace period')
-- Exercise the real heartbeat worker with an in-memory runtime. Let the first
-- monitor snapshot cross its freshness boundary while loading the old sample.
do
 local lib=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/'
 local function simulate(kind,path)
  local up,reads,sessions,probes,gates=285.99,0,0,0,0
  local run='/var/run/proxy-guard/'
  local prior={stamp='policy',raw_stamp='raw',boot='boot',generation='gen',native_session='native',
   fast_trip=1,fast_generation='watch',checked_uptime=280,success_deadline=300,gate_expires_uptime=299,
   allowed=true,last_ok=true,phase='healthy',successes=2,failures=0,last_success_uptime=280}
  if kind=='expired' then prior.last_success_uptime=264;prior.checked_uptime=264;prior.success_deadline=284;prior.gate_expires_uptime=283 end
  local files={[run..'status.json']={native_session='native',config_stamp='policy'},
   [run..'heartbeat.json']=prior,[run..'control-generation']='gen',[run..'heartbeat-poll']='1',
   ['/proc/sys/kernel/random/boot_id']='boot',[run..'firewall.json']={epoch=1,instance='policy'}}
  local config={enabled=true,mode='guard',_raw_stamp='raw',passwall_watch=kind~='unwatched',
   public_hb_interval=5,heartbeat_probe_budget=3,heartbeat_commit_reserve=1,heartbeat_lease=20,
   public_hb_recover=2,public_hb_fail=1}
  if path then
   local snapshot=files[run..'status.json']
   config.heartbeat_enabled=true;config.passwall_path='dual';config.public_hb_interval=10
   snapshot.phase='recovering';snapshot.blocked=true;snapshot.control_generation='gen'
   snapshot.passwall_probe_after=284
   -- The old request finishes after verification, but started before it.
   prior.started_uptime=283;prior.checked_uptime=285
   path(snapshot,prior,config)
  end
  local worker={config=function()return config end,devices=function()return {}end,
   only_observation_changed=function()return false end,
   policy_stamp=function()return 'policy'end,settle_probe_config=function()return true end,
   session=function()
    sessions=sessions+1
    if kind=='ages' and sessions==2 then up=286.02 end
    return 'native'
   end,
   gate=function()gates=gates+1;return 0,{result='applied',gate_expires_uptime=up+19}end,
   permit_timing=function()return 0 end}
  local modules={
   ['proxy-guard.core']={startup_deadline=function()return 0 end,exit_outcome=function()return 'off'end},
   ['proxy-guard.settings']={proxy=function()return {enabled='1',check_mode='public'}end},
   ['proxy-guard.api-auth']={},['proxy-guard.worker']=worker,
   ['proxy-guard.journal']={append=function()end},
   ['proxy_guard_native']={uptime=function()return up end},
   ['nixio.fs']={chmod=function()return true end},
   ['luci.jsonc']={parse=function(v)if type(v)=='string'then return files[v]end;return v end,
                  stringify=function(v)return v end}}
  local function open(path,mode)
   if path==run..'fast.json' then
    reads=reads+1
    files[path]={stamp='policy',phase='normal',updated_uptime=probes>0 and 287 or 282,
     trip=(kind=='incident' or kind=='switch' and probes>0) and 2 or 1,generation=kind=='restart' and 'next' or 'watch'}
   end
   if mode=='r' and not files[path] then return nil end
   return {read=function()local v=files[path];return type(v)=='table'and path or v end,
    write=function(_,v)files[path]=v;return true end,close=function()return true end}
  end
  local env=setmetatable({io={open=open},os={time=os.time,rename=function(a,b)files[b]=files[a];files[a]=nil;return true end},
   require=function(name)return assert(modules[name],name)end},{__index=_G})
  local chunk=assert(loadfile(lib..'proxy-guard/extensions.lua','t',env))
  if setfenv then setfenv(chunk,env) end
  local ext=chunk()
  ext.public_probe=function()
   probes=probes+1;up=288.68
   if kind=='failed' then return {ok=false,code=0,rc=7,timings={},checked_uptime=up} end
   return {ok=true,code=200,rc=0,timings={},checked_uptime=up}
  end
  local result=ext.heartbeat()
  if path and probes==1 then
   local duplicate=ext.heartbeat()
   check(duplicate.waiting=='interval' and probes==1,'a consumed path request cannot force a second probe')
  end
  return files[run..'heartbeat.json'],result,probes,gates,reads
 end
 local state,result,probes,gates,reads=simulate('ages')
 check(result.waiting=='fast_missing' and state.allowed and state.checked_uptime==280 and state.success_deadline==300 and
  probes==0 and gates==0 and reads==1,'a snapshot aging mid-read must defer without losing history or renewing a permit')
 state,result,probes,gates,reads=simulate('live')
 check(result.ok and state.allowed and state.phase=='healthy' and probes==1 and gates==1 and reads==2,
  'a live incident uses one snapshot at entry and checks again after transport')
 for _,kind in ipairs({'incident','expired','restart'})do
  state,result,probes,gates=simulate(kind)
  check(not state.allowed and state.phase=='recovering' and state.successes==1 and probes==1 and gates==0,
   kind..' must require fresh recovery evidence')
 end
 state,result,probes,gates,reads=simulate('unwatched')
 check(state.allowed and probes==1 and gates==1 and reads==0,'standalone heartbeat never reads the fast monitor')
 state,result,probes,gates=simulate('failed')
 check(not state.allowed and state.phase=='blocked' and probes==1 and gates==1 and state.lease_write.revocation,
  'a failed probe still revokes the prior grant')
 state,result,probes,gates=simulate('switch')
 check(result.waiting=='superseded' and probes==1 and gates==0 and state.checked_uptime==280,
  'a trip during the public probe discards the result')
 state,result,probes,gates=simulate('live',function()end)
 check(result.ok and state.started_uptime==285.99 and state.last_ok and probes==1 and gates==1,
  'a completed audit advances a heartbeat that would have waited for the regular interval')
 state,result,probes,gates=simulate('failed',function()end)
 check(not state.allowed and state.phase=='blocked' and state.lease_write.revocation and gates==1,
  'a failed path recheck uses the ordinary failure and revocation rules')
 for name,setup in pairs({
  pending=function(s)s.passwall_path_pending=true end,
  generation=function(s)s.control_generation='old' end,
  fresh=function(s,h)h.started_uptime=s.passwall_probe_after end,
  future=function(s)s.passwall_probe_after=290 end,
  fault=function(s,h)h.last_ok=false end,
  revoked=function(s,h)h.allowed=false end,
  outage=function(s)s.phase='blocked' end,
  unrelated=function(s,h,c)c.passwall_path=nil end,
  monitor=function(s,h,c)c.mode='monitor' end
 })do
  state,result,probes,gates=simulate('live',setup)
  check(result.waiting=='interval' and probes==0 and gates==0 and state.checked_uptime==285,
   name..' must not trigger a path heartbeat')
 end
 state,result,probes,gates=simulate('live',function(s,h)
  h.started_uptime=285.4;h.checked_uptime=285.6;s.passwall_probe_after=285.8
 end)
 check(result.waiting=='interval' and result.wake_uptime==286.4 and probes==0 and gates==0,
  'a burst of path changes keeps a one-second minimum between probe starts')
 for _,retry in ipairs({286.2,289})do
  state,result,probes,gates=simulate('live',function(s,h,c)
   h.started_uptime=285.4;h.checked_uptime=285.6;s.passwall_probe_after=285.8
   c.public_hb_interval=1;h.pending='grant';h.retry_uptime=retry
  end)
  check(result.waiting=='interval' and result.wake_uptime==math.min(retry,286.4) and
   state.retry_uptime==retry and state.success_deadline==300 and probes==0 and gates==0,
   'a covered grant must not lose the earlier renewal or path timer')
 end
end
-- Read the same fast snapshot at entry and at completion of a public probe.
do
 local names={'luci.jsonc','proxy-guard.settings','proxy-guard.clients','proxy-guard.journal',
  'proxy-guard.passwall-path','proxy_guard_native','proxy-guard.worker'}
 local saved,up={},204
 for _,name in ipairs(names)do saved[name]=package.loaded[name];package.loaded[name]={} end
 package.loaded.proxy_guard_native={version=core.VERSION,uptime=function()return up end}
 package.loaded['proxy-guard.worker']=nil
 local worker=require 'proxy-guard.worker'
 local function dependency(fn,name)
  for i=1,100 do
   local key,value=debug.getupvalue(fn,i)
   if not key then break end
   if key==name then return value end
  end
  error('missing dependency '..name)
 end
 local current=dependency(dependency(worker.tick,'sync_fast'),'fast_state')
 local f={stamp='policy',phase='normal',updated_uptime=200,trip=2,generation='current'}
 local c={passwall_watch=true}
 local p={trip=2,fast_generation='current',started=202}
 local hb={last_ok=true,allowed=true}
 check(current('policy',f)==f,'the watcher is still valid at exactly four seconds')
 up=204.01
 check(not current('policy',f),'the worker and official heartbeat expire the same fractional second')
 local aged=dependency(worker.tick,'aged_probe')
 check(aged(c,'policy',f,p,hb,false),'an unchanged watcher aging during a successful public round defers to the watcher')
 for k,v in pairs({trip=3,generation='restart',stamp='edited',holding=true,phase='delay',log_pending=true,
                    stale=true,probe_after=203,updated_uptime=201})do
  local before=f[k];f[k]=v
  check(not aged(c,'policy',f,p,hb,false),'a change to '..k..' must not look like snapshot expiry')
  f[k]=before
 end
 check(not aged(c,'policy',f,p,{last_ok=false,allowed=true},false) and
  not aged(c,'policy',f,p,{last_ok=true,allowed=false},false) and
  not aged(c,'policy',f,p,hb,true) and not aged(c,'policy',nil,p,hb,false),
  'faults, revocations, edits and missing snapshots keep their original protection')
 for _,name in ipairs(names)do package.loaded[name]=saved[name] end
end
print('PASS '..n..' heartbeat and API policy assertions')
