if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from bench import *
import pathlib
if label=='startup':startup();sys.exit(0)
time.sleep(36)
prep()
h.apply({'interval':'10','timeout':'4','fail_threshold':'3','recover_threshold':'2','debug':'0'})
ready('web')
lib=pathlib.Path('/usr/lib/proxy-guard')
assert pathlib.Path('/etc/pgvm-fixture').is_file() and pathlib.Path('/.proxy-guard-test-root').is_file()
instr=r"""
local function instrument()
 local name=arg[1]
 if name~='tick' and name~='heartbeat' then return end
 local n=require 'proxy_guard_native'
 local clock=n.uptime
 local results={}
 local total,begin=os.clock(),clock()
 local function wrap(label,fn)
  return function(...)
   local b,t=os.clock(),clock()
   local function done(...)
    local tm=results[label]or{0,0,0}
    tm[1]=tm[1]+1;tm[2]=tm[2]+(os.clock()-b)*1000;tm[3]=tm[3]+(clock()-t)*1000
    results[label]=tm
    return ...
   end
   return done(fn(...))
  end
 end
 for _,module in ipairs({'proxy-guard.clients','proxy-guard.worker','proxy-guard.extensions','proxy-guard.settings','proxy_guard_native'}) do
  local m=require(module)
  for k,f in pairs(m) do if type(f)=='function' and k~='uptime' then m[k]=wrap(k,f) end end
 end
 local key=n.nft_query
 n.nft_query=function(k)return wrap('nf_'..k,key)(k) end
 local old=io.popen
 io.popen=wrap('popen',old)
 local mem=collectgarbage('count')
 local exit=os.exit
 os.exit=function(...)
  local path='/mnt/pg-evidence/ticks.jsonl'
  local file=io.open(path,'a')
  if file then
   file:write(require('luci.jsonc').stringify({role=name,ms=(os.clock()-total)*1000,
    wt=(clock()-begin)*1000,t=begin,delta=collectgarbage('count')-mem,trace=results}),'\n')
   file:close()
  end
  return exit(...)
 end
end
instrument()
"""
for f in ('main.lua','extension-main.lua'):
 p=lib/f;text=p.read_text();p.write_text(text.replace('local json=',instr+'\nlocal json=',1) + '\nos.exit(0)\n' if f=='main.lua' else text.replace('\n','\n'+instr+'\n',1))
run('/etc/init.d/proxy-guard','restart')
ready('web')
time.sleep(4)
window('web',21,setup_pid())
h.apply({'check_mode':'public','public_hb_interval':'3','public_hb_timeout':'2','public_hb_fail':'2','public_hb_recover':'2'})
ready('public')
time.sleep(4)
window('public',32,setup_pid())
dump('last-state.json',read('status.json'))
dump('last-beat.json',read('heartbeat.json'))
flow(True,'after-public')
