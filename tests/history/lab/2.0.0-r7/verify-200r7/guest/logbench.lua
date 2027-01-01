assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
package.path=arg[1]..'/package/root/usr/lib/?.lua;'..package.path
local json=require 'luci.jsonc';local js={encode=json.stringify,decode=json.parse}
package.loaded['luci.jsonc']={parse=js.decode}
package.loaded['proxy-guard.settings']={}
package.loaded['proxy-guard.clients']={}
local data={}
package.loaded['proxy-guard.journal']={read=function(p)return data[p]end,warnings=function()return {}end}
local w=require 'proxy-guard.worker'
local paths={}
package.loaded['proxy-guard.journal'].read=function(p)paths[p]=true;return data[p]end
w.logs()
for _,size in ipairs({16,64,512})do
 local k,n=0,0
 local order={}; for p in pairs(paths)do order[#order+1]=p end; table.sort(order); for _,p in ipairs(order)do
  k=k+1
  local lines={'{not_json}'}
  for i=1,math.floor(size*1024/200)do
   n=n+1
   table.insert(lines,js.encode({event=i%3==0 and 'probe' or 'entry',level='info',time=1000000+i+k,recorded_uptime=i*5+k%5,message=string.rep('x',90),api_uuid='example'}))
  end
  data[p]=table.concat(lines,'\n')
 end
 local count=size==512 and 3 or 9
 local times={}
 local mem=0
 for i=1,count do
  collectgarbage('collect');local start=collectgarbage('count')
  local t=os.clock()
  local r=w.logs()
  times[i]=(os.clock()-t)*1000
  assert(#r.entries==200 and #r.details==100 and r.skipped==14 and r.entries[1].api_uuid==nil)
  mem=mem+(collectgarbage('count')-start)
 end
 table.sort(times)
 print('KiB/stream',size,'entries',n,'median ms',times[math.ceil(count/2)],'average uncollected KiB',math.floor(mem/count))
end
