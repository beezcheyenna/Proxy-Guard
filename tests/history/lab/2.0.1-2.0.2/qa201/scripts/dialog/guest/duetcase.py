if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from suite import *
import netlab,http.server
action=scene
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
def streamsource():
 import urllib.request as url
 class Endpoint(http.server.BaseHTTPRequestHandler):
  def log_message(self,*args):pass
  def do_GET(self):
   if self.path=='/root.crt':body=(D/'local.crt').read_bytes()
   elif self.path=='/nodes':
    with url.urlopen((D/'source').read_text(),timeout=22)as resp:body=resp.read()
   else:self.send_error(404);return
   self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 http.server.ThreadingHTTPServer(('10.88.0.2',20899),Endpoint).serve_forever()
def external():
 assert not P('/etc/config/proxy_guard').exists()
 assert not run('ip','route','show','default') and not run('ip','-6','route','show','default')
 assert run('cat','/sys/class/net/eth1/address')=='02:00:5e:01:02:11'
 for mod in ['dnsmasq','odhcpd','uhttpd','firewall','network']:run('/etc/init.d/'+mod,'stop',strict=False)
 run('ip','link','set','lo','up');run('ip','addr','replace','127.0.0.1/8','dev','lo')
 run('ip','link','set','eth0','nomaster',strict=False)
 run('ip','netns','add','lablan');run('ip','link','set','eth0','netns','lablan')
 run(*LAN,'ip','link','set','lo','up');run(*LAN,'ip','link','set','eth0','up')
 run(*LAN,'ip','addr','add','10.77.0.2/24','dev','eth0')
 run(*LAN,'ip','-6','addr','add','fd77:88::2/64','dev','eth0','nodad')
 run(*LAN,'ip','route','replace','default','via','10.77.0.1')
 run(*LAN,'ip','-6','route','replace','default','via','fd77:88::1')
 run('ip','netns','add','labwan')
 run('ip','link','set','eth1','netns','labwan')
 ns=P('/etc/netns/labwan');ns.mkdir(exist_ok=True,parents=True)
 (ns/'resolv.conf').write_text('nameserver 9.9.9.9\n')
 event('peer-only',lan=run(*LAN,'ip','route'))
 with (O/'outside.log').open('w')as out:
  rc=sp.call(WAN+['python3','-Bu','/mnt/qa/guest/duetcase.py',fw,combo,'outside',*options],stdout=out,stderr=sp.STDOUT)
 if rc:raise RuntimeError('outside preparation '+str(rc))
def outside():
 run('ip','link','set','lo','up')
 run('ip','link','set','eth1','up');run('ip','addr','add','10.88.0.2/24','dev','eth1')
 run('ip','-6','addr','add','fd88::2/64','dev','eth1','nodad')
 run('ip','route','replace','10.77.0.0/24','via','10.88.0.1')
 run('ip','-6','route','replace','fd77:88::/64','via','fd88::1')
 for k in ['9.9.9.9','9.9.9.10','9.9.9.20']:run('ip','addr','add',k+'/32','dev','lo')
 for k in ['2001:4860:99::9','2001:4860:99::20']:run('ip','-6','addr','add',k+'/128','dev','lo','nodad')
 assert not run('ip','route','show','default') and not run('ip','-6','route','show','default')
 run('ip','addr','show')
 event('separate-network',routes=run('ip','route'))
 run('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','3','-keyout',D/'local.key','-out',D/'local.crt','-subj','/CN=QA namespace only','-addext','basicConstraints=critical,CA:TRUE','-addext','subjectAltName='+','.join('DNS:'+n for n in 'one.test two.test *.browse.test api.ipify.org api64.ipify.org www.cloudflare.com www.google.com www.gstatic.com connectivity-check.ubuntu.com 4.ident.me hb.pghb.app'.split()))
 netlab.WAN=[]
 start(['/mnt/service/python','/mnt/qa/guest/wire.py','services'],O/'services.log')
 until(lambda:(D/'ready').exists(),44)
 panel=Panel();sub=secrets.token_hex(12)
 spec=panel.add(18341,sub=sub)
 if options[0]=='swap':panel.add(18342,sub=sub)
 (D/'source').write_text(spec['subscription'])
 start(['python3','-Bu','/mnt/qa/guest/duetcase.py',fw,combo,'streamsource'],O/'bridge.log')
 until(lambda:reachable('10.88.0.2',20899),15)
def router():
 assert run('cat','/sys/class/net/eth1/address')=='02:00:5e:01:02:01'
 assert not run('ip','route','show','default') and not run('ip','-6','route','show','default')
 uci({'lan.device':'br-lan','lan.proto':'static','lan.ipaddr':'10.77.0.1','lan.netmask':'255.255.255.0','lan.ip6addr':['fd77:88::1/64'],'wan6':None,'wan':'interface','wan.proto':'static','wan.device':'eth1','wan.ipaddr':'10.88.0.1','wan.netmask':'255.255.255.0','wan.gateway':'10.88.0.2','wan.ip6addr':'fd88::1/64','wan.ip6gw':'fd88::2','wan.dns':['9.9.9.9']},'network')
 uci({'@defaults[0].flow_offloading':0,'@defaults[0].flow_offloading_hw':0,'@zone[1].masq':1},'firewall')
 uci({'@dnsmasq[0].server':['9.9.9.9'],'@dnsmasq[0].noresolv':1},'dhcp')
 run('/etc/init.d/network','reload')
 until(lambda:reachable('10.88.0.2',20899),50)
 run('/etc/init.d/firewall','reload');run('/etc/init.d/dnsmasq','restart')
 with urllib.request.urlopen('http://10.88.0.2:20899/root.crt',timeout=15)as r:cert=r.read()
 assert b'BEGIN CERTIFICATE' in cert and len(cert)<5000
 with open('/etc/ssl/certs/ca-certificates.crt','ab')as ca:ca.write(b'\n'+cert)
 event('separate-gateway',ip=run('ip','-br','a'),routes=run('ip','route'))
def peercheck(tag):
 want=(['direct']*4 if tag=='plain' else ['silent']*4 if tag=='blocked'else ['proxy']*2+(['direct']*2 if combo.startswith('pw')else ['proxy']*2))
 hits=0
 for i in range(20):
  got=sample(tag+str(i))
  hits=hits+1 if got==want else 0
  if hits>=2:break
  time.sleep(1.8)
 report(tag+'.external',got,want)
 if tag in ('plain','service'):assert hits>=2,'service calibration'
def switch():
 app=APPS[combo[:2]]
 nodes=[r.split('=')[0] for r in run('uci','show',app).splitlines()if r.endswith('=nodes')]
 avail={run('uci','-q','get',v+'.port',strict=False):v.split('.')[1]for v in nodes}
 report('sub.pair',set(avail)>=set(['18341','18342']),True)
 assert '18342' in avail
 for i,k in enumerate(['18342','18341']):
  time.sleep(5)
  snapshot('active-'+str(i));event('node.requested',port=k,wall=time.time())
  uci({'@global[0].node':avail[k]},app)
  run('/etc/init.d/'+app,'restart',t=180)
  event('node.started',port=k,wall=time.time())
  time.sleep(4)
  s=wait_state('allowing',120)
  report('node'+str(i)+'.state',s.get('enforcement'),'allowing')
  report('node'+str(i)+'.port',run('uci','get',app+'.'+run('uci','get',app+'.@global[0].node')+'.port'),k)
  snapshot('switched-'+str(i))
  time.sleep(12)
def observe_pair():
 stop=threading.Event()
 observers=[threading.Thread(target=f,args=(stop,),daemon=True)for f in [changes,statefiles,poll]]
 for th in observers:th.start()
 try:
  if action=='activate':
   guard()
   s=wait_state('allowing',90);snapshot('ready')
   report('confirmed.up',s.get('enforcement'),'allowing')
   report('confirmed.enabled',run('uci','get','proxy_guard.main.enabled'),'1')
   report('confirmed.boot',run('uci','get','proxy_guard.main.boot_guard'),'1')
  elif action=='disrupted':
   time.sleep(12)
   s=snapshot('postboot-down')
   report('restarted.state',s.get('enforcement'),'blocked')
   report('restarted.boot',run('uci','get','proxy_guard.main.boot_guard'),'1')
  elif action=='restored':
   s=wait_state('allowing',159);snapshot('postboot-up')
   report('return.verified',s.get('enforcement'),'allowing')
  elif action=='change':switch()
  elif action=='pending':
   uci({'main.mode':'monitor','main.boot_guard':0},'proxy_guard')
   res=rpc('apply',{'confirm_flow':True})
   assert res.get('ok') and res.get('confirmation_required')
   def pending():
    tx=rpc('setup_info',{'ubus_rpc_session':'local'}).get('transaction')or {}
    if tx.get('phase')=='confirming':return tx.get('remaining')
   secs=until(pending,65,.3)
   event('pending.before-reboot',remaining=secs)
   report('pending.trial',run('uci','get','proxy_guard.main.mode'),'monitor')
  elif action=='trialresult':
   s=wait_state('allowing',130)
   snapshot('trial-rebooted')
   report('rollback.guard',run('uci','get','proxy_guard.main.mode'),'guard')
   report('rollback.boot',run('uci','get','proxy_guard.main.boot_guard'),'1')
   report('rollback.network',s.get('enforcement'),'allowing')
   report('rollback.no-pending',bool(rpc('setup_info',{'ubus_rpc_session':'local'}).get('transaction')),False)
  elif action=='after':
   snapshot('terminal')
   diagnostics()
 finally:
  stop.set()
  for t in observers:t.join(6)
if action=='streamsource':streamsource()
elif action=='external':external()
elif action=='outside':outside()
elif action=='lanwan':router()
elif action in ('plain','service','healthy','blocked','resumed'):peercheck(action)
elif action in ('disconnect','reconnect'):flag('fail' if action=='disconnect'else '')
elif action=='connect':
 client(combo,dict(port=18341,protocol='vless',subscription='http://10.88.0.2:20899/nodes',tls=False),'redirect')
elif action=='startwatch':
 event('wire-active',wall=time.time())
 start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','495'],O/'sender.log')
 time.sleep(3)
elif action=='endwatch':
 (D/'stop').touch();time.sleep(3)
 event('wire-finished',wall=time.time())
 report('stream.sampled',len(rows('sent'))>6,True)
else:observe_pair()

