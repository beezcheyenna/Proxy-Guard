if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,shutil
base=P('scripts/base')
dst=P('scripts/docshots')
assert P.cwd().name=='2.0.1'
assert hashlib.sha256(P('source.sha256').read_bytes()).hexdigest()=='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
for f in ['runner.py','guest/init.sh','ui/start.sh','vmguard.py']:
 assert (base/f).read_bytes()==(dst/f).read_bytes()
def replace(s,a,b):
 assert s.count(a)==1,a
 return s.replace(a,b)
s=(base/'ui_run.py').read_text()
s=replace(s,"if case.scene in ('ui-live','ui-board'", "if case.scene in ('ui-docshots','ui-live','ui-board'")
s=replace(s,"'current'if case.scene=='ui-current'", "'docshots' if case.scene=='ui-docshots' else 'current'if case.scene=='ui-current'")
s=replace(s, "g.do('uci export proxy_guard; ubus call proxy_guard status','ui-before.txt')", """g.do('set -e; test "$(uci get proxy_guard.main.api_enabled)" = 0; test "$(uci get proxy_guard.main.mode)" = guard; sha256sum /etc/config/proxy_guard; uci export proxy_guard; ubus -S call proxy_guard status','ui-before.txt')
 g.do('sh /mnt/qa/guest/observe.sh </dev/null >/mnt/out/observe.log 2>&1 & echo started','watch.txt')""")
s=replace(s, "g.do('uci export proxy_guard; ubus call proxy_guard status; cat /proc/uptime','ui-after.txt')", """g.do('touch /tmp/docshots-end; sha256sum /etc/config/proxy_guard; uci export proxy_guard; ubus -S call proxy_guard status; cat /proc/uptime','ui-after.txt')""")
(dst/'ui_run.py').write_text(s)
s=(base/'guest/suite.py').read_text()
s=replace(s,"   if 'website' in options:guard", """   if 'docshots' in options:
    guard(check_mode='web',targets=['https://one.test/health|204','https://two.test/health|204'],interval=30,timeout=4,fail_threshold=3,recover_threshold=2,client_auto_ports=0,passwall_watch=0,passwall_log_watch=0,boot_guard=0,api_enabled=0,diagnostics_enabled=0,proxy_client='passwall',schedule_enabled=1,schedule_repeat='daily',schedule_start='04:00:00',schedule_end='04:30:00',schedule_utc_offset='+08:00')
   elif 'website' in options:guard""")
(dst/'guest/suite.py').write_text(s)
m=P('src/package/i18n')
catalog=(m/'messages.tsv').read_text().splitlines()
labels={}
for n in (261,801,802,803,805,842,865,866,870,922,864):
 z,e,j=catalog[n-1].split('\t')
 vals={'en':e,'zh':z,'ja':j}
 for k in ['fa','ru']:vals[k]=json.loads((m/(k+'.json')).read_text())[e]
 for k,v in vals.items():labels.setdefault(k,{})[str(n)]=v
(dst/'ui/labels.json').write_text(json.dumps(labels,ensure_ascii=False,indent=1)+'\n')
s=(base/'ui/check.cjs').read_text().split('const wizard=')[0]
s=replace(s,"p.on('pageerror',e=>mark('js-error',e.message.slice(0,220)))", """p.on('pageerror',e=>mark('js-error',e.message.includes('uci/get')&&e.message.includes('-32002')?'login-uci-denied':e.name))""")
i=s.index(" if(scene==='ui-board'")
j=s.index(" p.on('dialog'",i)
s=s[:i]+""" p.on('response',async r=>{
   if(!r.url().includes('ubus')||r.status()!==200||r.request().method()!=='POST')return
   try{
     const raw=await r.json()
     for(const entry of Array.isArray(raw)?raw:[raw]){
      const o=entry?.result?.[1]
      if(!o?.enforcement||!o?.mode||!o?.check_mode)continue
      const state={enabled:o.enabled,mode:o.mode,phase:o.phase,enforcement:o.enforcement,stale:o.stale,method:o.check_mode,latest:o.last_probe_ok,version:o.version,revision:o.package_release}
      latest.set(lang,state)
      mark('state.'+lang,state)
     }
   }catch{}
 })
"""+s[j:]
(dst/'ui/check.cjs').write_text(s+(P('docshots/controller.cjs')).read_text())

