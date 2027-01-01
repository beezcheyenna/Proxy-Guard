if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from bench import *
if label=='startup':startup();sys.exit(0)
time.sleep(38)
prep()
h.apply({'interval':'10','timeout':'4','fail_threshold':'3','recover_threshold':'2','debug':'0'})
ready('web')
def measure(name,cmd):
 t=now();p=sp.run(cmd,shell=True,text=True,capture_output=True,timeout=80)
 line('profile.jsonl',dict(name=name,elapsed=now()-t,rc=p.returncode,out=p.stdout,err=p.stderr))
 print(name,p.returncode,now()-t,p.stdout[:1200],p.stderr[:230],flush=True)
measure('lua',"""lua - <<'LUA'
package.path='/usr/lib/?.lua;'..package.path
local n=require 'proxy_guard_native'
local c=require 'proxy-guard.clients'
local w=require 'proxy-guard.worker'
local s=require 'proxy-guard.settings'
local json=require 'luci.jsonc'
local p=assert(io.open('/var/run/proxy-guard/status.json','r'))
local prev=json.parse(p:read('*a')); p:close()
print(prev.fast_config.resume_guard,prev.fast_config.client_profile.revision~=nil,prev.fast_config.passwall_path)
local u=s.proxy()
local function b(k,count,f)
 local ct=os.clock()
 local t=n.uptime()
 for i=1,count do f() end
 print(k,(n.uptime()-t)*1000/count,(os.clock()-ct)*1000/count)
end
b('client',12,function()assert(c.resolve('passwall',true).available)end)
b('matches',20,function()assert(c.profile_matches(prev.fast_config.client_profile,u.proxy_client))end)
b('config',12,function()w.config(nil,true,{capture_profile=true})end)
b('reuse',12,function()w.config(nil,true,{previous=prev,overview=true})end)
b('nft',20,function()assert(n.nft_query('policy'))end)
b('inventory',20,function()assert(n.nft_query('tables'));assert(n.nft_query('flows'))end)
b('table',20,function()assert(w.table_state(prev.config_stamp,true).complete)end)
b('api',4,function()w.status(false)end)
LUA""")
measure('netlink',"nft add table inet pgbench && nft 'add set inet pgbench test { typeof meta time; flags interval; }'; t=$(date +%s); end=$((t+3)); printf 'flush set inet pgbench test\\nadd element inet pgbench test { %s-%s }\\n' $t $end >/tmp/tt.nft; for i in $(seq 1 40);do nft -f /tmp/tt.nft || break;done; nft delete table inet pgbench")
measure('service',"""cd /tmp;cp /usr/lib/proxy-guard/*.uc ./;echo "import { services } from './services.uc';import { readfile } from 'fs'; let c=json(readfile('/var/run/proxy-guard/status.json')).fast_config;for (let i=0;i<60;i++) services(c.dns_mode,c.client_profile);" >timing.uc; ucode timing.uc""")
