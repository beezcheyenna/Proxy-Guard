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
