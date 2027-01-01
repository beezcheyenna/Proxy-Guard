assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
package.path='/usr/lib/?.lua;'..package.path
local journal=require 'proxy-guard.journal'
assert(journal.clear())
for i=1,275 do
  assert(journal.append('events',16,{level='info',event='sample',time=os.time(),message=string.format('rotation-%04d',i)},false))
end
print('ok')

