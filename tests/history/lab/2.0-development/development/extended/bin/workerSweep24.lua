assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
local root=assert(os.getenv('PG_SOURCE'))
package.path=root..'/package/root/usr/lib/?.lua;'..package.path
local up,finish,tag,current,cfg,seen,fast,hb,opened,checked,started
local core=require 'proxy-guard.core'
local json={parse=function(k) if k=='fast' then return fast elseif k=='hb' then return hb end end}
for _,name in ipairs({'proxy-guard.api-auth','proxy-guard.passwall-path','proxy-guard.journal','proxy-guard.clients'})do package.loaded[name]={} end
package.loaded['luci.jsonc']=json
package.loaded['proxy-guard.settings']={proxy=function()return {} end}
package.loaded.proxy_guard_native={version=core.VERSION,uptime=function()return up end,session=function()return 'session' end}
local worker=require 'proxy-guard.worker'
local ext=require 'proxy-guard.extensions'
local function replace(name,fn)
 for i=1,140 do
  local k=debug.getupvalue(worker.tick,i)
  if k==name then debug.setupvalue(worker.tick,i,fn);return end
  if not k then break end
 end
 error(name)
end
core.startup_deadline=function()return 0 end
worker.devices=function()return {} end
worker.settle_probe_config=function()return true,tag=='edit' end
local function quiet() end
local function never() error('unexpected side effect') end
local function valid()return true end
local function off()return false end
local fw={complete=true,epoch=1,instance='table',alive={lan=true},heartbeat_alive={lan=true},global={}}
replace('config',function()return cfg end)
replace('saved',function()return current end)
replace('compatibility',valid)
replace('table_state',function()return fw end)
replace('policy_stamp',function()return 'stamp' end)
replace('persist_policy',quiet)
replace('check_lease',quiet)
replace('update_guard_present',off)
replace('schedule_state',quiet)
replace('publish',function(c,s)
 if s.probe_running then started=started+1 end
 seen=ext.heartbeat_state(c,s.config_stamp)
 if s.probe_waiting then checked=s.probe_waiting end
end)
local files={['/proc/sys/kernel/random/boot_id']='boot',['/var/run/proxy-guard/control-generation']='gen',
 ['/var/run/proxy-guard/heartbeat.json']='hb',['/var/run/proxy-guard/fast.json']='fast'}
io.open=function(p,m)
 assert(m=='r',p)
 local v=files[p]
 if v then return {read=function()return v end,close=quiet} end
end
os.execute=never;io.popen=never;os.remove=never;os.rename=never
package.loaded['proxy-guard.udp']={probe=function(c)
 up=finish
 if tag=='trip'then fast.trip=3 elseif tag=='restart'then fast.generation='next'
 elseif tag=='delay'then fast.phase='delay'
 elseif tag=='failed'then hb.allowed=false;hb.last_ok=false;hb.checked_uptime=up;hb.phase='blocked';fast.updated_uptime=math.floor(up)
 elseif tag=='after_read'then up=204;opened=true end
 return {enabled=true,ok=true}
end}
local hb_orig=ext.heartbeat_state
ext.heartbeat_state=function(...)
 if opened then up=finish;opened=false end
 return hb_orig(...)
end
local counts={}
local function run(ms,test)
 finish=200+ms/1000
 up=203.49;tag=test;opened=false;seen=nil;checked=nil;started=0
 fast={stamp='stamp',trip=2,generation='watch',phase='normal',updated_uptime=200}
 current={native_session='session',config_stamp='stamp',phase='healthy',blocked=false,last_probe_ok=true,
    fast_generation='watch',fast_trip=2,heartbeat_probe_seen=197,last_probe=196}
 cfg={enabled=true,mode='guard',passwall_watch=true,heartbeat_enabled=true,udp_check=true,lease_seconds=35,
   interval=5,_raw_stamp='raw',self_heal=true,interfaces={'lan'}}
 hb={stamp='stamp',boot='boot',generation='gen',native_session='session',fast_trip=2,fast_generation='watch',
  raw_stamp='raw',checked_uptime=202.4,success_deadline=222.4,phase='healthy',last_ok=true,allowed=true,failures=0}
 assert(worker.tick(false))
 assert(started==1 and checked and not current.probe_running and current.last_probe==196 and current.heartbeat_probe_seen==197)
 if tag=='delay'or tag=='trip'or tag=='restart' then assert(checked=='fast_changed',tag)
 elseif tag=='failed'then assert(checked=='heartbeat_changed' and not seen.last_ok and not seen.allowed)
 elseif test=='edit'then assert(checked~='fast_missing')
 else assert(seen.stale and not seen.allowed and seen.phase=='waiting') end
 counts[tag]=counts[tag]or{}
 counts[tag][checked]=(counts[tag][checked]or 0)+1
end
for gap=4010,5500,10 do
 for _,key in ipairs({'normal','after_read','edit','trip','restart','delay','failed'})do run(gap,key) end
end
for k,v in pairs(counts)do for name,n in pairs(v)do print(k,name,n)end end
