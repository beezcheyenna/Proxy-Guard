if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os
from pathlib import Path as P
old=P(os.environ['OLD'])/'scripts/status-time2'
new=P('scripts/status6')
def extract(txt,start,end):return txt[txt.index(start):txt.index(end,txt.index(start)+1)]
def read(name):return (old/name).read_text()
def create(name,s):(new/name).write_text(s)
s=read('guest/netlab.py')
s=s.replace(" run('/etc/init.d/firewall','reload');run('/etc/init.d/dnsmasq','restart')"," run('/etc/init.d/dnsmasq','restart')")
s=''.join(line for line in s.splitlines(True)if "'firewall')"not in line and "run(*LAN,'ping'"not in line)
create('guest/netlab.py',s)
s=read('guest/suite.py')
create('guest/suite.py',"""from netlab import *
fw,combo,scene,*options=sys.argv[1:]
assert (fw,combo) == ('ow25','pwxr')
"""+extract(s,'def rpc(','def snapshot')+extract(s,'def apply(','def wait_state')+extract(s,'def flag(','def exercise()')+"""
if __name__=='__main__':
 assert scene=='six-status'
 topo()
 panel=Panel()
 spec=panel.add(18341,'vless','tcp',False)
 assert client(combo,spec,'redirect')=='passwall'
 until(lambda:reachable('127.0.0.1',1070),60)
 guard(client_auto_ports=0,proxy_client='passwall',diagnostics_enabled=1,exit_check=1,expected_exit4='9.9.9.9')
 def live():
  s=rpc('status',{'overview':True})
  return (s.get('exit_check')or{}).get('outcome')=='match' and (s.get('fast_watch')or{}).get('phase')=='normal'
 until(live,105,1)
 event('exit:ok')
""")
s=read('guest/checkstage.py').replace('+63','+42').replace("['wrong-exit','fail','ok']","['wrong-exit','ok']")
s=s[:s.index(" report(stage+'.version")]+""" ex=st.get('exit_check',{})
 log=rpc('logs')
 last=[dict(time=x['time'],message=x['message']) for x in log.get('entries',[]) if 'IPv4'in x.get('message','') or '定时'in x.get('message','')]
 write('observations',stage=stage,exit_check=ex,events=last,schedule=st.get('schedule'))
 print('read',stage,ex.get('outcome'),len(last))
"""
create('guest/checkstage.py',s)
s=read('ui_run.py')
s=s[:s.index(' if case.scene')] + """ assert case.scene=='ui-current'
 g.do('python3 -Bu /mnt/qa/guest/suite.py ow25 pwxr six-status >/mnt/out/setup.log 2>&1; r=$?; tail -c 360 /mnt/out/setup.log; exit $r','ui-fixture.txt',355)
""" + s[s.index(' b=Machine'):]
s=''.join(l for l in s.splitlines(True) if 'timeline.sh' not in l).replace("touch /tmp/end-sampling; sleep 1; ","")
create('ui_run.py',s)
s=read('ui/check.cjs')
s=s[:s.index('async function observe')] + extract(s,'async function openPage','const wizard=') + extract(s,'async function signal','async function panel')
s=s.replace('await observe();','')
s=s[:s.index(" if(scene==='ui-board'")]+s[s.index(" p.on('dialog'"):]
s+=""" 
async function observeExit(){
 p.on('response',async r=>{
  if(!r.url().includes('ubus')||r.request().method()!=='POST'||r.status()!==200)return
  try {
   const result=await r.json()
   for(const entry of (Array.isArray(result)?result:[result])){
    const s=entry.result?.[1]
    if (s?.exit_check?.enabled)mark('rpc.exit',{outcome:s.exit_check.outcome??null,enabled:s.exit_check.enabled,time:s.heartbeat?.checked_at})
   }
  } catch {}
 })
}
""" + P('status6/steps.js').read_text()+"""
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  await run()
  mark('complete',true)
 }catch(e){
  mark('driver-error',String(e).slice(0,450));console.error(e.stack?.slice(0,680));process.exitCode=2
 }finally{await browser.close()}
})()
"""
create('ui/check.cjs',s)
