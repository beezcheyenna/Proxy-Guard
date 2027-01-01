assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
-- Exercise the shipping Lua status and freshness predicates with a controlled clock and kernel table.
local t, sample, gates, previous, active
local function none() end
local function empty()return{}end
package.loaded['proxy-guard.core']={VERSION='2.0.0',schedule=function()return{active=false,clock_valid=true}end}
for _,name in ipairs{'luci.jsonc','proxy-guard.settings','proxy-guard.clients','proxy-guard.passwall-path','proxy-guard.journal'}do package.loaded[name]={} end
package.loaded['proxy-guard.extensions']={heartbeat_state=empty,api_summary=empty}
package.loaded['proxy_guard_native']={version='2.0.0',uptime=function()return t end}
local W=assert(loadfile(arg[1]))()
local status=W.status
local function set(obj,name,value)
 for i=1,90 do
  local n,v=debug.getupvalue(obj,i)
  if n==name then
   assert(debug.setupvalue(obj,i,value)==name)
   return v
  end
 end
 error('missing input '..name)
end
local function positive() return true end
W.devices=function()return {'lan'}end
set(status,'saved',function()return previous end)
set(status,'config',function(_,_,o)
 o.fast=sample
 return {interfaces={'lan'},enabled=true,mode='guard',passwall_watch=true,check_mode='web',fail_threshold=2}
end)
set(status,'policy_stamp',function()return 'same' end)
set(status,'table_state',function()
 return {complete=true,exists=true,global={},alive={lan=gates[1]},remaining={lan=30},service_remaining={lan=5},service_alive={lan=gates[2]},api={},api_blocked={},blocked={}}
end)
set(status,'compatibility',positive)
set(status,'read',none)
set(status,'decoded',none)
set(status,'update_guard_present',function()return false end)
io.popen=function()error('unexpected host command')end
os.execute=io.popen
io.open=function()error('unexpected host file')end
print('state,health,service,second_fraction,probe_id,input_phase,snapshot_stale,published_phase,enforcement,blocked')
for _,which in ipairs{'immediate','age4','age5','future1','future2','absent','mismatch','no_timestamp'}do
 for _,tick in ipairs{0.01,0.99}do
  t=335+tick
  for _,health in ipairs{true,false}do for _,service in ipairs{true,false}do
   gates={health,service}
   local fresh=(which=='immediate'or which=='age4'or which=='future1')
   local age=({immediate=0,age4=4,age5=5,future1=-1,future2=-2})[which]or 0
   local phase=(health and service) and 'normal' or 'delay'
   previous={updated_uptime=335,config_stamp='same',last_probe_id=4,phase=(health and service) and 'healthy' or 'blocked',last_connectivity_ok=health}
   sample={updated_uptime=335-age,stamp='same',phase=phase,holding=phase=='delay',tcp=true,udp=true,dns=true,stale=false,gate_ok=true}
   if which=='absent'then sample=false elseif which=='mismatch'then sample.stamp='old'elseif which=='no_timestamp'then sample.updated_uptime=nil end
   local output,applied=status(true)
   assert(applied and output.firewall_present and output.last_probe_id==4 and not output.stale)
   local ft=output.fast_watch
   assert(ft and ft.enabled and (ft.stale==true)==(not fresh))
   if fresh then assert(ft.phase==phase)else assert(ft.phase==nil)end
   if not health or not service then
    assert(output.enforcement=='blocked' and output.blocked==true and output.phase=='blocked')
   elseif not fresh then assert(output.enforcement=='unverified' and output.blocked==nil)
   else assert(output.enforcement=='allowing' and output.blocked==false)end
   print(table.concat({which,tostring(health),tostring(service),tostring(tick),4,phase,tostring(ft.stale),tostring(ft.phase),output.enforcement,tostring(output.blocked)},','))
  end end
 end
end
if arg[2] then
 local out
 local function up(obj,name)
  for n=1,100 do
   local key,val=debug.getupvalue(obj,n)
   if key==name then return val end
  end
  error('missing '..name)
 end
 local now=up(status,'now')
 local ok,steps=true,{}
 W.devices=function(_,allow_wait)
  if not ok and not allow_wait then error('no interface')end
  return {'lan'}
 end
 for _,row in ipairs{{68.01,false},{68.99,true},{69.01,false},{70.01,true}}do
  t=row[1];ok=row[2]
  local stamp=now()
  assert(stamp==math.floor(row[1]))
  gates={false,true}
  sample={updated_uptime=stamp,stamp='same',phase='normal',holding=false,stale=false,gate_ok=true,tcp=true,udp=true,dns=true}
  previous={updated_uptime=stamp,config_stamp='same',phase=ok and 'starting'or 'waiting_interface',last_probe_id=4}
  local q,match=status(true)
  assert(match and q.firewall_present and not q.stale)
  assert(q.interface_waiting==not ok)
  assert(q.enforcement==(ok and 'blocked'or'unverified') and q.phase==(ok and 'starting'or'waiting_interface'))
  steps[#steps+1]={t,q.updated_uptime,tostring(q.interface_waiting),q.enforcement,q.phase}
 end
 assert(steps[1][2]==steps[2][2] and steps[3][2]<steps[4][2])
 for _,s in ipairs(steps) do io.stderr:write(table.concat(s,','),'\n') end
end
