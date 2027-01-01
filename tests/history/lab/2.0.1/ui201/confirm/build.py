if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,json,shutil,re
key=sys.argv[1]
assert re.fullmatch(r'[a-z0-9]+',key)
s=P('scripts/base')
d=P('scripts/confirm'+key)
shutil.copytree(s,d)
f=d/'runner.py'
f.write_text(f.read_text().replace('with Case(*sys.argv[1:]) as c:c.run()',"""with Case(*(i.replace(':','_')for i in sys.argv[1:])) as c:c.run()"""))
f=d/'guest/suite.py' 
t=f.read_text().replace("elif 'current' in options:guard(client_auto_ports=0,proxy_client='passwall',diagnostics_enabled=1)","elif 'current' in options:guard(client_auto_ports=0,proxy_client='passwall',diagnostics_enabled=1,api_enabled=1,check_mode='web',interval=5,timeout=2,fail_threshold=2,recover_threshold=2,targets=['https://one.test/health|204','https://two.test/health|204'])")
assert t!=f.read_text()
# Only establish the temporary local fixture and guard. Do not restart or run firewall suites.
t=t.replace(' packet_control()\n panel=Panel()',' panel=Panel()')
t=t.replace("if scene not in ('calibrate','ui-live'):exercise()","""assert scene=='dashboard'
   guard(client_auto_ports=0,proxy_client='passwall',diagnostics_enabled=1,api_enabled=1,check_mode='web',interval=5,timeout=2,fail_threshold=2,recover_threshold=2,targets=['https://one.test/health|204','https://two.test/health|204'])
   st=wait_state('allowing',60)
   report('initial.mode',st.get('enforcement'),'allowing')
   report('initial.check',st.get('check_mode'),'web')""")
f.write_text(t)
f=d/'ui_run.py'
t=f.read_text().replace("uci export proxy_guard; ubus call proxy_guard status","sha256sum /etc/config/proxy_guard; uci -q get proxy_guard.main.socks_port; uci -q get proxy_guard.main.api_enabled; uci -q get proxy_guard.main.client_auto_ports; ubus call proxy_guard status")
f.write_text(t)
texts=dict()
for lang,loc in [('en','en'),('zh','zh-cn'),('ja','ja'),('ru','ru'),('fa','fa')]:
 tr=dict()
 for k,v in re.findall(r'msgid ("[^\n]+")\nmsgstr ("[^\n]+")',(P('src/package/i18n')/(loc+'.po')).read_text()):
  tr[json.loads(k)]=json.loads(v)
 texts[lang]=tr
(d/'ui/expect.json').write_text(json.dumps(texts,ensure_ascii=False))
c=(s/'ui/check.cjs').read_text()
c=c[:c.index('async function inspect()')].replace("p.on('response',r=>", "installWatcher(p)\n p.on('response',r=>")
c=c.replace("e.message.slice(0,220)","e.message.includes('-32002')?'LuCI uci/get -32002':e.name")
c=c.replace("await p.goto(url,{waitUntil:'domcontentloaded'})","await p.goto(url,{waitUntil:'domcontentloaded',timeout:34000})")
c+=P('confirm/driver-b.cjs' if key=='b' else 'confirm/driver.cjs').read_text()
if key=='c':
 c=c.replace("Object.entries({rotation,clear,report,probe,raw})","Object.entries({probe})").replace("count('clear_logs')],[0,1,1]","count('clear_logs')],[0,0,0]")
 c=c.replace("http:v.diagnostics?.http_code,reason","http:v.diagnostics?.http_code,curl:v.diagnostics?.curl_code,reason")
(d/'ui/check.cjs').write_text(c)
for n,j in texts.items():print(n,len(j),j.get('Replace UUID'),j.get('Cancel'),j.get('User cleared the plugin logs'))

