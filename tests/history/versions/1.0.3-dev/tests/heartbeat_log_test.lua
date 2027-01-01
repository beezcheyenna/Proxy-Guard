assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
-- Exercise the production ordinary log journal in the isolated fixture.
package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
assert(io.open('/etc/pgvm-fixture','r'),'isolated fixture required')
local journal=require 'proxy-guard.journal'
local root='/tmp/pg-heartbeat-log-test/'
assert(os.execute('mkdir -p '..root)==0)
for i=1,64 do
 local key=debug.getupvalue(journal.append,i)
 if key=='run' then debug.setupvalue(journal.append,i,root);break end
end
for _,kib in ipairs({16,512})do
 local path=root..'api-events.jsonl'
 local f=assert(io.open(path,'w'));assert(f:write(string.rep('x',kib*1024+1)));f:close()
 assert(journal.append('api-events',kib,{time=os.time(),event='api_block',message='rotation fixture'}))
 f=assert(io.open(path..'.1','r'));assert(f:seek('end')==kib*1024+1);f:close()
 f=assert(io.open(path,'r'));local line=f:read('*a');f:close()
 assert(#line<1024 and line:find('rotation fixture',1,true))
 os.remove(path);os.remove(path..'.1')
end
assert(os.execute('mkdir -p '..root..'events.jsonl; touch '..root..'events.jsonl/test')==0)
assert(not journal.append('events',64,{time=os.time(),event='fault',message='log unavailable'}))
assert(not journal.clear())
local warnings=journal.warnings()
assert(#warnings==2 and warnings[1].source=='events' and warnings[2].source=='clear-logs')
assert(os.execute('rm -f '..root..'events.jsonl/test')==0)
assert(journal.clear() and #journal.warnings()==0)
assert(require('nixio.fs').mkfifo(root..'events.jsonl','600'))
assert(journal.read(root..'events.jsonl')==nil)
assert(not journal.append('events',64,{time=os.time(),event='fault',message='log is a pipe'}))
assert(journal.clear() and #journal.warnings()==0)
print('PASS journal rotations, append/clear failure isolation, special files and recovery')

-- Reproduce the log RPC's actual rotation and wall-clock sorting. Incident
-- ordering must survive both NTP correction and the fast process restarting.
local worker=require 'proxy-guard.worker'
local json=require 'luci.jsonc'
local function row(wall,id,started,stage,elapsed)
 return json.stringify({time=wall,level='info',message=stage,event='fast_'..stage,stage=stage,
    incident={id=id,started_uptime=started,elapsed=elapsed,holding=true}})..'\n'
end
local original_read=journal.read
for _,adjustment in ipairs({0,300,-300}) do
 local t=1800000000
 local previous=row(t,'a:350',350,'blocked',0)
 local current=row(t+10+adjustment,'a:350',350,'sensitive',10)..
    row(t+20+adjustment,'b:370',370,'boot_wait',0)
 journal.read=function(path)
    if path:match('/fast%-events%.jsonl%.1$') then return previous end
    if path:match('/fast%-events%.jsonl$') then return current end
 end
 local log=worker.logs(false)
 local first,second=log.incidents[1],log.incidents[2]
 assert(#log.incidents==2 and first.id=='a:350' and second.id=='b:370')
 assert(first.steps[1].stage=='blocked' and first.steps[1].elapsed==0)
 assert(first.steps[2].stage=='sensitive' and first.steps[2].elapsed==10)
 assert(first.summary.superseded and not second.summary.superseded)
 assert(#log.entries==3 and log.entries[1].time<=log.entries[2].time and
     log.entries[2].time<=log.entries[3].time)
end
local future={}
for i=1,205 do
 future[i]=json.stringify({time=1800010000+i,recorded_uptime=100+i,level='info',event='old',message='old'})..'\n'
end
journal.read=function(path)
 if path:match('/events%.jsonl%.1$') then return table.concat(future) end
 if path:match('/heartbeat%-events%.jsonl$') then
    return json.stringify({time=1800000000,recorded_uptime=306,level='error',event='new',message='latest'})..'\n'
 end
end
local latest=worker.logs(false).entries
assert(#latest==200 and latest[200].event=='new','new event hidden after wall-clock rollback')
journal.read=original_read
print('PASS recovery chronology across rotated journals, clock steps and fast process generations')

-- Only report zero unconditionally for an acknowledged main gate revocation.
-- A busy transaction samples the current kernel policy, which can be live,
-- expired, or unreadable independently of the main probe's earlier snapshot.
local event_ttl
for i=1,100 do
    local name,fn=debug.getupvalue(worker.tick,i)
    if not name then break end
    if name=='event_lease_remaining' then event_ttl=fn;break end
end
assert(event_ttl)
local cfg={mode='guard',interfaces={'br-lan'},heartbeat_enabled=true}
local function sample(main,official)
    return {complete=true,alive={['br-lan']=main>0},remaining={['br-lan']=main},
        heartbeat_remaining={['br-lan']=official}}
end
local previous=sample(20,12)
local original_table_state=worker.table_state
local current,reads=nil,0
worker.table_state=function(stamp)
    assert(stamp=='current-policy')
    reads=reads+1
    return current
end
assert(event_ttl(cfg,previous,'current-policy','revoked')==0 and reads==0)
assert(event_ttl(cfg,previous,'current-policy',nil)==12 and reads==0)
current=sample(14,7)
assert(event_ttl(cfg,previous,'current-policy','busy')==7 and reads==1)
current=sample(0,7)
assert(event_ttl(cfg,previous,'current-policy','busy')==0 and reads==2)
current={complete=false}
assert(event_ttl(cfg,previous,'current-policy','busy')==nil and reads==3)
cfg.mode='monitor'
assert(event_ttl(cfg,previous,'current-policy','busy')==nil and reads==3)
worker.table_state=original_table_state
print('PASS phase event reports committed, pending, expired and unknown permit TTL')
