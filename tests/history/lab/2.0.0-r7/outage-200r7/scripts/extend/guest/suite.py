if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from netlab import *
import meter
import concurrent.futures as cf
fw,combo,scene,*options=sys.argv[1:]
def rows(key):
 p=O/(key+'.jsonl')
 if not p.exists():return []
 return [json.loads(x) for x in p.read_text().splitlines()if x.endswith('}')]
def report(key,seen,want,note=''):
 write('checks',key=key,seen=seen,want=want,result='ok' if seen==want else 'review',note=note)
 print(key,seen,'expected',want,flush=True)
def classify(row,arrivals):
 a=[x for x in arrivals if x['tag']==row['tag']]
 if not a:return 'missing' if row['echo'] else 'silent'
 peer=a[0]['source']
 if peer in ['10.77.0.2','fd77:88::2','10.88.0.1','10.77.0.60','fd77:88::60']:kind='direct'
 elif peer in ['9.9.9.20','9.9.9.9','9.9.9.10','2001:4860:99::20','2001:4860:99::9','10.88.0.2','fd88::2','127.0.0.1','::1']:kind='proxy'
 else:kind='unknown'
 return kind if row['echo']else 'oneway-'+kind
def sample(key):
 raw=json.loads(run(*LAN,'python3','-Bu','/mnt/qa/guest/wire.py',key,t=20))
 rec=rows('arrivals')
 paths=[classify(r,rec)for r in raw]
 write('samples',key=key,probes=raw,paths=paths)
 return paths
def packet_control():
 paths=sample('plain')
 report('control.pre-direct',paths,['direct']*4)
 assert paths==['direct']*4,'LAN baseline'
 run('nft','add','table','inet','qa_hold')
 try:
  run('nft','add','chain','inet','qa_hold','hold','{ type filter hook forward priority -60; policy accept; }')
  run('nft','add','rule','inet','qa_hold','hold','iifname','br-lan','counter','drop')
  stopped=sample('closed');ctr=run('nft','list','table','inet','qa_hold')
  write('hold',counters=ctr)
  report('control.silent',stopped,['silent']*4)
  assert stopped==['silent']*4 and 'packets 0 ' not in ctr,'hold control'
 finally:run('nft','delete','table','inet','qa_hold')
 again=sample('baseline')
 report('control.restored',again,['direct']*4);assert again==paths
def rpc(name='status',obj=None):
 return json.loads(run('ubus','-t','45','-S','call','proxy_guard',name,json.dumps(obj or {}),t=50))
def snapshot(key):
 (O/(key+'.nft')).write_text(run('nft','-a','list','ruleset',strict=False))
 x=rpc();write('snapshots',key=key,state=x)
 return x
def setup():
 if 'dyn' in options or 'native' in options:(D/'dyn').touch()
 for n in ['native','bursts','slow','static','coredns','fixed','builtin','multi']:
  if n in options:(D/n).touch()
 topo(scene in ('house','swap','office','houseweb'))
 if scene in ('house','houseweb') and 'builtin'in options:
  stock=P('/usr/share/passwall/rules/gfwlist')
  assert stock.is_file()and 'googlevideo.com' in stock.read_text().splitlines()
  event('passwall:unchanged-list',host='qa-lab.googlevideo.com',file=str(stock),digest=hashlib.sha256(stock.read_bytes()).hexdigest())
 if scene in ('house','houseweb') and 'builtin'not in options:
  rule=P('/etc/passwall/rules/proxy_host' if 'native'in options else '/usr/share/passwall/rules/proxy_host')
  if 'native' in options and 'static' in options:rule=P('/etc/passwall/rules/direct_host')
  if 'native' in options:assert rule.is_file(),str(rule)
  if rule.is_file():
   with rule.open('a')as f:print('\nzone.example.net',file=f)
  event('passwall:rule',host='zone.example.net',found=rule.is_file(),file=str(rule))
 packet_control()
 panel=Panel()
 proto=options[0] if options else 'vless'
 net=options[1] if len(options)>1 else 'tcp'
 tls=proto=='trojan' or 'tls' in options
 spec=panel.add(18341,proto,net,tls)
 way='stock' if 'stock' in options else 'tproxy' if 'tproxy' in options else 'tun' if 'tun' in options else 'redirect'
 app=client(combo,spec,way)
 expected=['proxy','proxy']+(['direct','direct'] if app=='passwall' and way=='redirect' else ['proxy','proxy'])
 if app=='homeproxy' and way=='stock':
  import re
  table=run('nft','list','set','inet','fw4','homeproxy_routing_port',strict=False)
  if not '8443' in table:time.sleep(8);table=run('nft','list','set','inet','fw4','homeproxy_routing_port',strict=False)
  write('stock',table=table)
  assert '8443' in table and '23456'not in table
  expected=['proxy','direct','proxy','direct']
 last=None;consecutive=0
 for i in range(36):
  time.sleep(2)
  last=sample('pre'+str(i))
  if last==expected:consecutive+=1
  else:consecutive=0
  if consecutive>=2:break
 report('control.proxy',last,expected)
 snapshot('pre')
 if consecutive<2:raise RuntimeError('client not reliably ready '+str(last))
 if scene in ('house','houseweb'):
  if 'dyn'in options:
   assert 'psw_black' in run('nft','list','set','inet','passwall','psw_gfw' if 'builtin'in options else 'psw_black')
   (O/'resolver-capabilities.txt').write_text(run('dnsmasq','--version'))
   side=start(['dnsmasq','--no-daemon','--conf-file=/dev/null','--no-hosts','--no-resolv','--cache-size=0','--listen-address=10.77.0.1','--bind-interfaces','--port=29539','--server=9.9.9.9','--nftset=/zone.example.net/4#inet#passwall#psw_black'],O/'extra-resolver.log')
   time.sleep(1)
   report('custom.resolver',side.poll(),None)
   if side.poll()!=None:raise RuntimeError('resolver')
  if 'native'in options:
   now=run('nft','list','set','inet','passwall','psw_gfw' if 'builtin'in options else 'psw_black',strict=False)
   (O/'before-dns.txt').write_text(now)
  for addr in ('9.9.9.9','10.77.0.1'):
   reply=run(*LAN,'nslookup','m88.zone.example.net',addr,t=12,strict=False)
   write('ns-control',resolver=addr,answer=reply[-340:])
  run(*LAN,'python3','-Bu','/mnt/qa/guest/activity.py','7',t=29)
  if 'native'in options:
   (O/'after-dns.txt').write_text(run('nft','list','set','inet','passwall','psw_gfw' if 'builtin'in options else 'psw_black',strict=False))
   (D/'main').touch()
  pages=rows('visits')
  report('http.control',any(z.get('code')==204 for z in pages),True)
  if not any(z.get('code')==204 for z in pages):raise RuntimeError('house before protection')
  for f in ['visits','responses','dns-activity']:
   m=O/(f+'.jsonl')
   if m.exists():m.rename(O/('control-'+f+'.jsonl'))
 event('calibrated',paths=last)
 return expected,panel,app
def diagnostics():
 try:
  for f in ['/tmp/log/passwall2.log','/tmp/log/passwall.log','/tmp/log/homeproxy.log','/tmp/nikki/run.log','/tmp/openclash.log','/var/log/homeproxy.log']:
   path=P(f)
   if path.is_file():
    import re
    redacted=[l[:270] for l in path.read_text(errors='replace').splitlines()[-90:] if not re.search('://|uuid|token|passw(or)?d|secret|subid|key|密码|订阅',l,re.I)]
    (O/('diag-'+path.name)).write_text('\n'.join(redacted))
  (O/'last.nft').write_text(run('nft','-a','list','ruleset',strict=False))
  (O/'last.txt').write_text(run('netstat','-lnptu',strict=False)+'\n'+run('ip','-br','a',strict=False))
  (O/'last-guard.uci').write_text(run('uci','export','proxy_guard',strict=False))
  (O/'files.txt').write_text(run('ls','-la','/var/run/proxy-guard',strict=False))
  (O/'last.json').write_text(json.dumps(rpc(),ensure_ascii=False,indent=1))
  write('milestones',step='end',disk=run('df','-h','/mnt/out'))
 except Exception as e:print('capture problem',type(e).__name__)
def apply(change,mode='confirm',limit=105):
 event('set',action=mode,keys=list(change))
 uci({'main.'+k:v for k,v in change.items()},'proxy_guard')
 began=clock();requested=False;owned=None;doing=False;last=None
 while clock()<began+limit:
  try:
   obs=rpc('setup_info',{'ubus_rpc_session':'local'})
   tx=obs.get('transaction') or {}
   state=(tx.get('phase'),tx.get('verification'),obs.get('active_enabled'),(obs.get('last_result')or {}).get('phase'))
   if state!=last:
    write('setup',state=state,remaining=tx.get('remaining'));last=state
   if not tx:
    if doing:
     event('transaction:ended',result=state)
     if mode=='expiry':return
     raise RuntimeError('trial ended before confirmation '+str(state))
    if not requested:
     res=rpc('apply',{'confirm_flow':True})
     if res.get('ok'):
      requested=True;owned=res.get('transaction')
      if not res.get('confirmation_required'):return
     else:write('setup',apply_error=str(res.get('error',''))[:140])
   elif tx.get('phase')=='confirming':
    doing=True
    if mode=='expiry':time.sleep(.8);continue
    if tx.get('claimable'):
     data=rpc('setup_claim')
     if data.get('ok'):owned=data.get('transaction')
    auth=tx if tx.get('token')else owned
    if auth and auth.get('id')==tx.get('id') and auth.get('token') and tx.get('verification')!='unverified':
     res=rpc('setup_cancel'if mode=='cancel'else'setup_confirm',{'id':auth['id'],'token':auth['token']})
     if res.get('ok'):event('transaction:'+mode);return
     write('setup',confirm_error=str(res.get('error',''))[:140])
  except (json.JSONDecodeError,sp.TimeoutExpired)as exc:write('setup',error=type(exc).__name__)
  time.sleep(.65)
 raise TimeoutError('setup '+str(last))
def guard(**extra):
 opts=dict(enabled=1,setup_complete=1,mode='guard',check_mode='public',exit_check=0,proxy_client='auto',client_auto_ports=1,passwall_watch=1,passwall_log_watch=1,boot_guard=1,fast_wait_enabled=1,fast_wait_seconds=3,fast_stable_enabled=1,fast_stable_seconds=12,socks_port=1070,ipv6_protect=1,interfaces=['br-lan'],sources4=['10.77.0.0/24'],sources6=['fd77:88::/64'],local4=['10.77.0.0/24'],local6=['fd77:88::/64'],startup_grace=0)
 opts.update(extra);apply(opts)
def wait_state(what,sec=68):
 end=clock()+sec
 while clock()<end:
  s=rpc('status',{'live':True})
  write('wait',want=what,phase=s.get('phase'),enforcement=s.get('enforcement'),reasons=s.get('block_reasons'),reason=s.get('reason'))
  if s.get('enforcement')==what and not s.get('stale'):return s
  time.sleep(1)
 return s
def gate(label,what,paths,sec=68):
 s=wait_state(what,sec)
 report(label+'.verdict',s.get('enforcement'),what)
 time.sleep(1.5)
 snapshot(label)
 for i in range(2):report(label+'.flow'+str(i),sample(label+str(i)),paths)
 return s
def changes(stop):
 import struct,select
 # Read-only netfilter multicast. Never send messages or modify tables through this socket.
 try:
  with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,12) as s:
   s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4194304)
   # Set the private observer's receive buffer only, leaving system defaults intact.
   prior=s.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF)
   try:
    if prior<4194304:s.setsockopt(socket.SOL_SOCKET,getattr(socket,'SO_RCVBUFFORCE',33),4194304)
   except OSError:pass
   write('receiver',prior=prior,actual=s.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF))
   s.bind((0,1<<6))
   sampled=0
   while not stop.is_set():
    if not select.select([s],[],[],.35)[0]:continue
    try:data,anc,flags,addr=s.recvmsg(262144)
    except OSError as err:
     if err.errno!=105:raise
     write('observe-err',what='lost part of multicast event stream');continue
    stamp=clock()
    if flags&socket.MSG_TRUNC:write('observe-err',what='truncated')
    off=0
    while off+20<=len(data):
     n,typ,fl,seq,pid=struct.unpack_from('=IHHII',data,off)
     if n<20 or off+n>len(data):break
     code=typ&255
     if typ>>8==10 and code in (0,2,3,5,6,8,9,11,12,14):
      fields={};a=off+20
      while a+4<=off+n:
       size,k=struct.unpack_from('=HH',data,a);k&=0x3fff
       if size<4 or a+size>off+n:break
       if k<=2 and size<108:fields[k]=data[a+4:a+size].split(b'\0')[0].decode('ascii','ignore')
       a+=(size+3)&~3
      tab=fields.get(1,'')
      if tab.startswith(('proxy_guard','passwall')) and (sampled<85000 or tab in ('passwall','passwall2')):
       write('events',recv=stamp,op=code,table=tab,name=fields.get(2,''),batch=seq,size=n)
       sampled+=1
     off+=(n+3)&~3
 except Exception as exc:write('observe-err',what=str(exc)[:120])
def statefiles(stop):
 import re
 root=P('/var/run/proxy-guard')
 known={};prev=clock()
 while not stop.wait(.22):
  now=clock()
  if now-prev>.45:write('timing',gap=now-prev)
  prev=now
  for item in root.glob('*.json'):
   if not any(k in item.name for k in ('fast','lease','heartbeat','status','health','permit','path','firewall')):continue
   try:
    st=item.stat()
    if known.get(item.name)==st.st_mtime_ns or st.st_size>65536:continue
    data=json.loads(item.read_text())
    known[item.name]=st.st_mtime_ns
    keys='phase state reason block_reasons enforcement event checked_uptime generation active success last_success allowed expires uptime stale last_probe_ok lease_write fast_trip health service episode holding recovery permit_remaining verified pid result revocation passwall_path_pending passwall_path_error probe_waiting firewall_error permit_retry observed_at last_connectivity_ok expires_uptime passwall_elements_since success_count recovery_progress probation_at schedule_prearmed schedule_recheck schedule_release successes failures failure_progress count started_at attempt_ms'.split()
    if isinstance(data,dict):
     write('file-events',name=item.name,value={k:data[k]for k in keys if k in data})
   except (OSError,ValueError):pass
def record_events(stop):
 import re
 n=0
 try:
  with sp.Popen(['nft','-nn','monitor'],stdout=sp.PIPE,stderr=(O/'nft-monitor.log').open('w'),text=True,bufsize=1)as proc:
   (D/'observer-pid').write_text(str(proc.pid))
   for line in proc.stdout:
    if stop.is_set():break
    if ('proxy_guard' in line or 'passwall' in line or 'psw_' in line) and (n<40000 or "psw_gfw" in line or "psw_black" in line or "_ifaces" in line):
     write('nft-event',text=line.strip()[:340]);n+=1
   proc.terminate()
 except Exception as e:write('observe-err',what=type(e).__name__)
def poll(stop):
 import re
 prev=clock();n=0
 while not stop.is_set():
  t=clock();n+=1
  try:
   text=run('nft','-nn','list','table','inet','proxy_guard',strict=False,t=7)
   ifaces={k:re.findall(r'\bbr-lan\b',v)[:1]for k,v in re.findall(r'set (\w+_ifaces) \{([^}]+)',text)}
   drops=[l.strip()[:360]for l in text.splitlines() if 'drop' in l and 'counter packets' in l and 'packets 0 'not in l]
   write('kernel',start=t,expires={k:v.split('elements =')[-1].strip()[:184] for k,v in re.findall(r'set (\w+_ifaces) \{([^}]+)',text) if 'elements ='in v},delta=t-prev,ifaces=ifaces,drops=drops[:18],size=len(text));prev=t
   if n%3==1:
    s=rpc()
    write('status',value={key:s.get(key)for key in ['enforcement','phase','block_reasons','reason','stale','heartbeat','fast_watch','lease_write','permit','sampled_at','last_success','exit_check','last_connectivity_ok','last_probe_ok','failure_progress','probe_cpu_ms','passwall_path_error','passwall_path_pending','firewall_error','firewall_busy','permit_pending','permit_retry','last_error','last_probe_at','firewall_present','probe_waiting','services','service','schedule_active','service_ready'] if key in s})
  except Exception as e:write('observe-err',what=type(e).__name__)
  stop.wait(max(.15,1.0-(clock()-t)))
def summarize_logs():
 import re
 # Collect only relevant events in this private, disposable instance.
 source=run('logread',strict=False)
 sensitive=re.compile(r'key|token|access_id|password|secret|subscribe|uuid|://',re.I)
 saved=[ln[:460] for ln in source.splitlines() if re.search(r'proxy.guard|passwall|firewall|netifd|chinadns|nftable|阻断|规则|防火墙',ln,re.I) and not sensitive.search(ln)]
 (O/'system-filtered.log').write_text('\n'.join(saved)+'\n')
 write('log-counts',lines=len(source.splitlines()),saved=len(saved))
 directory=P('/var/run/proxy-guard')
 for name in ['events','heartbeat-events','fast-events','supervision-events','checks']:
  for ver in ['.1','']:
   p=directory/(name+'.jsonl'+ver)
   if p.is_file():
    for ln in p.read_text(errors='ignore').splitlines():
     try:entry=json.loads(ln)
     except ValueError:continue
     for_removal=[k for k in entry if sensitive.search(k)]
     for k in for_removal:entry.pop(k)
     write('product-events',source=name,entry=entry)
def staged_visits():
 # Same client, same timeouts, same safety settings. Only LAN DNS use varies.
 def window(label,sec,pageindex):
  def note(what):
   event('window:'+what,window=label,seconds=sec,offset=pageindex,wall=time.time())
  note('begin')
  if pageindex is None:time.sleep(sec)
  else:
   run(*LAN,'python3','-Bu','/mnt/qa/guest/activity.py',str(sec),str(pageindex),label,t=sec+15)
  note('end')
 if 'plainonly'in options:
  event('guard:disabled')
  report('plugin.off',rpc().get('enabled'),False)
 else:
  switches={}
  if 'watch0'in options:switches['passwall_watch']=0
  if 'log0'in options:switches['passwall_log_watch']=0
  guard(fast_wait_seconds=15,fast_stable_seconds=60,**switches)
  s=gate('startup','allowing',expected,103)
  if s.get('enforcement')!='allowing':return
  normal('qualified',142)
 event('ping:stable',wall=time.time());event('natural:start',wall=time.time())
 p=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','292'],O/'sender.log')
 try:
  for label,t,i in [('quiet-1',13,None),('browse-1',34,20),('quiet-2',23,None),('browse-2',35,54),('quiet-3',24,None)]:
   window(label,t,i)
  event('natural:end',wall=time.time())
 finally:
  (D/'stop').touch();p.wait(timeout=13)
 snapshot('after-sessions')
 q=rows('sent');seen={v['tag']for v in rows('arrivals')}
 report('path.probes',len(q)>50,True)
 report('path.missing',sum(r['tag']not in seen for g in q for r in g['probes']),0)
 report('path.visits',sum(v.get('code')!=204 for v in rows('visits')),0)
 report('path.ping',sum(not t.get('ok')for t in rows('ping')if t['target'].startswith('wan')and t['start']>=next(v['t']for v in rows('milestones')if v['step']=='natural:start')),0)
 report('path.processed',sum(v['op']in [12,14] and v['table']=='passwall' for v in rows('events'))>1,'fixed' not in options)
 (O/'client-set.txt').write_text(run('nft','list','set','inet','passwall','psw_gfw' if 'builtin'in options else 'psw_black',strict=False))
def pass_diary(stop):
 # Compare the observed subscription revision and the saved path decision.
 root=P('/var/run/proxy-guard')
 prev={};snap=None;logs=None;decision={};last_query=clock()-1
 try:
  with (O/'system-window.log').open('ab') as f:
   logs=sp.Popen(['logread','-f','-e','proxy.guard|[pP]ass[Ww]all|firewall|netifd'],stdin=sp.DEVNULL,stdout=f,stderr=f)
  while not stop.wait(.075):
   def read(n):
    try:return (root/n).read_text().strip()[:262]
    except OSError:return None
   try:
    file=root/'pw-decision.json'
    stat=file.stat()
    if stat.st_mtime_ns!=prev.get('mtime'):
     a=json.loads(file.read_text());prev['mtime']=stat.st_mtime_ns
     decision={k:a.get(k)for k in ('closed','updated','recheck','audit_seconds','error','scope_change','change')}
   except (OSError,ValueError):decision={};prev.clear()
   current=read('pw-set-change')or''
   row={'set':current,'scope':read('pw-scope-change')or'','requested':(root/'pw-full-request').is_file(),'busy':(root/'pw-full-busy').is_file(),'match':decision.get('change')==current,'decision':decision}
   if snap!=row:write('path-audit',**row);snap=row
   if clock()-last_query>=1.1:
    last_query=clock()
    for typ,path in [('client','/etc/config/passwall'),('rules','/tmp/etc/passwall/PSW_RULE.nft')]:
     try:
      fi=P(path);m=fi.stat();short=[m.st_ino,m.st_size,m.st_mtime_ns]
      if prev.get(typ)!=short:
       prev[typ]=short;write('config-sample',kind=typ,stat=short,sha=hashlib.sha256(fi.read_bytes()).hexdigest())
     except OSError:pass
 except Exception as e:write('observe-err',what='watch '+str(e)[:55])
 finally:
  if logs and logs.poll()==None:logs.terminate();logs.wait(timeout=5)
def run_watch(dur):
 event('natural:start',seconds=dur)
 proc=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch',str(dur)],O/'sender.log')
 proc.wait(timeout=dur+20)
 assert proc.returncode==0
 event('natural:end')
 trace=rows('sent')
 rec={x['tag']:x for x in rows('arrivals')}
 mismatch=[]
 for group in trace:
  got=[classify(r,[rec[r['tag']]] if r['tag'] in rec else []) for r in group['probes']]
  if got!=expected:mismatch.append([group['n'],got])
 report('continuous.groups',len(trace)>dur*.55,True)
 report('continuous.paths',len(mismatch),0,str(mismatch[:10]))
 report('persistent.lost',sum('error'in k for k in rows('keep')),0)
def flag(name):
 (D/'condition').write_text(name);event('fixture:response',flag=name)
def focus_ab():
 # Only the disposable guest takes this shared lock. The tested package and its timers stay untouched.
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
 guard(fast_wait_seconds=15,fast_stable_seconds=60)
 s=gate('startup','allowing',expected,103)
 assert s.get('enforcement')=='allowing'
 normal('qualified',142)
 ready=D/'edge-ready';held=D/'edge-held';release=D/'edge-release';ready.touch()
 event('ping:stable',wall=time.time());event('natural:start',wall=time.time())
 sender=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','440'],O/'sender.log')
 def phase(label,sec,offset,span):
  event('window:begin',window=label,seconds=span,reader_s=sec,offset=offset,wall=time.time())
  h=None;page=None;beg=clock()
  if sec:
   for tag in [held,release]:
    if tag.exists():tag.unlink()
   h=start(['ucode','/mnt/qa/guest/read-fw4.uc','shared'],O/(label+'-reader.log'))
   until(lambda:held.exists()or h.poll()!=None,12,.015)
   assert held.exists() and h.poll()==None,'could not establish reader'
   beg=clock()
   write('pressure',stage='held',label=label,mode='shared',pid=h.pid,target=sec,wall=time.time(),detail=[v for v in P('/proc/locks').read_text().splitlines()if str(h.pid)in v.split()])
  try:
   if offset is not None:
    page=start(LAN+['python3','-Bu','/mnt/qa/guest/activity.py','7',str(offset),label],O/(label+'-visit.log'))
   if h:time.sleep(max(0,beg+sec-clock()))
  finally:
   if h:
    release.touch();rc=h.wait(timeout=4)
    write('pressure',stage='released',label=label,rc=rc,elapsed=clock()-beg,wall=time.time())
    assert rc==0
  if page:assert page.wait(timeout=22)==0
  time.sleep(max(0,beg+span-clock()))
  event('window:end',window=label,wall=time.time())
 try:
  for block in [('browse-only',0,10,17),('reader-only',4.95,None,17),('short',3.30,20,26),('near',3.85,30,26),('long-1',4.95,40,29),('long-2',4.95,50,29),('long-3',4.95,60,29),('browse-end',0,70,23)]:
   phase(*block)
  event('natural:end',wall=time.time())
 finally:
  (D/'stop').touch();sender.wait(timeout=13)
 report('sender.exit',sender.returncode,0)
 snapshot('after-sessions')
 q=rows('sent');seen={v['tag']for v in rows('arrivals')}
 report('path.probes',len(q)>100,True)
 report('path.missing',sum(r['tag']not in seen for g in q for r in g['probes']),0)
 report('path.visits',sum(v.get('code')!=204 for v in rows('visits')),0)
 report('path.ping',sum(not t.get('ok')for t in rows('ping')if t['target'].startswith('wan')and t['start']>=next(v['t']for v in rows('milestones')if v['step']=='natural:start')),0)
 report('path.processed',sum(v['op']in [12,14] and v['table']=='passwall' for v in rows('events'))>1,True)
 (O/'client-set.txt').write_text(run('nft','list','set','inet','passwall','psw_black',strict=False))


def isolate7():
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 assert not run('ip','-n','labwan','route','show','default') and not run('ip','-n','labwan','-6','route','show','default')
 ipcheck='ipcase'in options; off='offcase'in options; fast='multi'in options
 if off:
  assert not rpc().get('enabled')
 else:
  args=dict(fast_wait_seconds=15,fast_stable_seconds=60)
  if 'nowatch' in options:args.update(passwall_watch=0)
  if ipcheck:args.update(exit_provider='text',exit_check=1,expected_exit4='9.9.9.9',timeout=2)
  guard(**args)
  assert gate('usable','allowing',expected,110).get('enforcement')=='allowing'
  normal('qualified',150)
 keys=['enabled','client_auto_ports','passwall_watch','passwall_log_watch','exit_provider','exit_check','fast_wait_seconds','fast_stable_seconds','public_hb_timeout','public_hb_interval']
 event('experiment:config',opts={i:run('uci','-q','get','proxy_guard.main.'+i,strict=False)for i in keys})
 def ctrl():
  return {f:hashlib.sha256(P(f).read_bytes()).hexdigest()for f in ['/etc/config/passwall','/etc/config/proxy_guard','/etc/config/firewall']if P(f).exists()}
 event('before',config=ctrl())
 worker=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','480'],O/'sender.log')
 finished=threading.Event()
 def sample7():
  while not finished.is_set():
   q=clock()
   try:
    s=rpc('status',{'live':True});e=s.get('exit_check')or{};h=s.get('heartbeat')or{};p=s.get('permit')or{}
    write('state7',query=q,state=s.get('enforcement'),why=s.get('reason'),codes=s.get('block_reasons'),permit=p.get('remaining_seconds'),confirmed=p.get('verified'),outcome=e.get('outcome'),mismatch=e.get('mismatch_pending'),beat=h.get('phase'),http=h.get('http_code'),inconclusive=h.get('inconclusive'),last_ok=h.get('last_success_uptime'),lease=h.get('lease_write'),fast=(s.get('fast_watch')or{}).get('phase'),check=s.get('passwall_path_pending'),error=s.get('passwall_path_error'),firewall=s.get('firewall_error'))
   except Exception as e:write('sample7err',what=type(e).__name__)
   finished.wait(max(.1,.73-(clock()-q)))
 th=threading.Thread(target=sample7,daemon=True);th.start()
 start7=clock()
 def phase(label,duration,action=None,offset=0,count=None):
  start0=clock()
  event('window:begin',window=label,action=action,seconds=duration,offset=offset)
  proc=None
  if action=='reload':
   event('fw4:begin',label=label)
   run('/etc/init.d/firewall','reload',t=38)
   event('fw4:end',label=label)
  if action=='browse':
   proc=start(LAN+['python3','-Bu','/mnt/qa/guest/activity.py',str(duration),str(offset),label],O/(label+'-activity.log'))
  if action in ('ip-both-timeout','ip-primary-timeout'):flag(action)
  if count:
   until(lambda:len([x for x in rows('https-begin')if x['host']=='4.ident.me' and x['flag']==action and x['t']>=start0])>=count,12*count+12,.075)
  else:time.sleep(max(0,start0+duration-clock()))
  if proc:report('activity.'+label,proc.wait(timeout=14),0)
  if action in ('ip-both-timeout','ip-primary-timeout'):flag('')
  event('window:end',window=label)
 event('natural:start',wall=time.time())
 try:
  phase('steady',10)
  if ipcheck:
   phase('primary-only',18,'ip-primary-timeout')
   phase('known-good',10)
   for lab,n in [('once-1',1),('once-2',1),('twice',2)]:
    phase(lab,0,'ip-both-timeout',count=n)
    phase('good-'+lab,13)
   for trial in ['A','B']:
    phase('sustained-'+trial,32,'ip-both-timeout')
    phase('recovered-'+trial,21)
  elif fast:
   for label,offset in [('fast-1',21),('fast-2',92),('fast-3',162)]:
    phase(label,16,'browse',offset)
    phase('pause-'+label,20)
  else:
   phase('only-dns',15,'browse',20)
   phase('idle',14)
   for seq in [1,2,3]:
    phase('reload-'+str(seq),36,'reload')
   phase('after-dns',18,'browse',58)
   phase('settle',13)
  event('natural:end',wall=time.time())
 finally:
  (D/'stop').touch();finished.set();th.join(8);worker.wait(timeout=12)
  report('sender.rc',worker.returncode,0)
  event('after',config=ctrl())
 report('capture.gaps',len(rows('sample7err')),0)
 report('steady.final',snapshot('finished').get('enforcement'),'off'if off else 'allowing')
 report('gateways.lost',sum(1 for p in rows('ping')if p['start']>=start7 and p['target'].startswith('gateway') and not p['ok']),0)


def exercise():
 end=threading.Event()
 observers=[threading.Thread(target=f,args=(end,),daemon=True)for f in [poll,changes,statefiles,record_events,meter.sample]]
 pingtest='ping'in options
 if pingtest or ('native'in options and scene.startswith('house')):observers.append(threading.Thread(target=pass_diary,args=(end,),daemon=True))
 for th in observers:th.start()
 try:
  if pingtest:
   pingproc=start(LAN+['python3','-Bu','/mnt/qa/guest/pingcheck.py'],O/'ping.log')
   event('ping:start',wall=time.time())
   time.sleep(5)
   for dest in ['wan4','wan6','gateway4','gateway6']:
    report('ping.before.'+dest,sum(v['target']==dest and v.get('ok')for v in rows('ping'))>=2,True)
  if 'isolated'in options:
   isolate7();return
  if 'focus'in options:
   focus_ab();return
  if 'waves'in options:
   staged_visits();return
  if scene=='dashboard':
   if 'website' in options:guard(check_mode='web',interval=5,timeout=2,fail_threshold=2,recover_threshold=2,targets=['https://one.test/health|204','https://two.test/health|204'])
   elif 'current' in options:guard(client_auto_ports=0,proxy_client='passwall',diagnostics_enabled=1)
   elif 'standard' in options:guard(fast_wait_seconds=15,fast_stable_seconds=60)
   elif 'apitest' in options:guard(api_enabled=1,diagnostics_enabled=1,api_default_seconds=12,api_max_seconds=180)
   else:guard()
   gate('prepared','allowing',expected,80);normal('ui-settled')
   (D/'session-path').write_text(json.dumps(expected))
   return
  if scene=='uitrack':
   event('ui-open',real=time.time())
   time.sleep(40)
   gate('pretest','allowing',expected,7)
   flag('fail');event('ui-outage',real=time.time())
   gate('confirmed','blocked',['silent']*4,35)
   time.sleep(29);gate('lasting','blocked',['silent']*4,8)
   flag('');event('ui-recover',real=time.time())
   gate('again','allowing',expected,65)
   time.sleep(7);event('ui-completed',real=time.time())
   return
  if scene in ('textbad','textweb','textoff','textmanual','textgood','threshold','tolerance','webstrict','dnsudp','exitext','sensitive','dualstage','compareweb','delay','flow','daybreak','overlap','autodetect','manualxy','interval','settle','multiusers'):
   focused()
   return
  if scene in ('schedule','scope','exit','manual','udp','observe','rollback','cancel','service'):
   special()
   return
  if scene=='house' and 'unwatched'in options:
   guard(fast_wait_seconds=15,fast_stable_seconds=60,client_auto_ports=0,passwall_watch=0,passwall_log_watch=0,boot_guard=0,proxy_client='passwall')
  elif scene=='houseweb':
   guard(fast_wait_seconds=15,fast_stable_seconds=60,check_mode='web',targets=['https://one.test/health|204','https://two.test/health|204'])
  elif scene in ('house','watch'):
   guard(fast_wait_seconds=15,fast_stable_seconds=60)
  elif scene=='web':
   guard(check_mode='web',interval=5,timeout=2,fail_threshold=2,recover_threshold=2,targets=['https://one.test/health|204','https://two.test/health|204'])
  elif scene=='monitor':guard(mode='monitor',boot_guard=0)
  else:guard()
  if scene=='monitor':
   time.sleep(14);snapshot('monitor');flag('fail');time.sleep(21)
   s=snapshot('monitor-failure')
   report('monitor.no-block',s.get('enforcement')!='blocked',True)
   report('monitor.data',sample('advisory'),expected)
   flag('');time.sleep(14);snapshot('monitor-recover')
   return
  s=gate('healthy','allowing',expected,102)
  if s.get('enforcement')!='allowing':return
  if scene in ('watch','house','houseweb'):
   # Wait for both the 120 s boot boundary and completion of temporary sensitive mode.
   deadline=clock()+140
   while clock()<deadline:
    s=rpc()
    if clock()>125 and s.get('enforcement')=='allowing' and s.get('fast_watch',{}).get('phase') not in ('delay','sensitive','recovering'):break
    time.sleep(2.5)
   snapshot('stable-entry')
   if 'screen'in options:
    (D/'wait-ui').touch();until(lambda:(D/'release-ui').exists(),235,.42)
    event('browser:sync',wall=time.time());time.sleep(19)
   if pingtest:
    event('ping:stable',wall=time.time())
    time.sleep(7)
   if scene.startswith('house'):
    activity=start(LAN+['python3','-Bu','/mnt/qa/guest/activity.py',options[-1]],O/'activity.log')
   run_watch(int(options[-1]))
   if scene.startswith('house'):
    activity.wait(timeout=20)
    page=rows('visits')
    report('dns.bulk',len(page)>int(options[-1])*.35,True)
    report('browser.failed',sum(r.get('code')!=204 for r in page),0)
    report('browser.connection',len(rows('dns-activity'))>5,True)
    if 'dyn'in options or 'native'in options:
     adds=sum(e.get('table','').startswith('passwall')and e.get('op')in(12,14)for e in rows('events'))
     data=run('nft','list','set','inet','passwall','psw_white' if 'static'in options else 'psw_black',strict=False)
     (O/'client-set.txt').write_text(data)
     report('client.change',adds>0 or data.count('9.9.10.')>12,True,str(adds))
   snapshot('after-watch')
   if pingtest:
    time.sleep(15);event('ping:post',wall=time.time());snapshot('after-idle')
   return
  if scene=='web':
   time.sleep(18);flag('partial');time.sleep(18);gate('one-good','allowing',expected,8)
  if scene in ('cycle','web','renew'):
   flag('fail');gate('failure','blocked',['silent']*4,50)
   flag('');gate('restore','allowing',expected,90)
   apply({'enabled':0,'boot_guard':0})
   gate('off','off',expected,35)
  if scene=='restart':
   event('stop-client');run('/etc/init.d/'+app,'stop',t=150)
   gate('down','blocked',['silent']*4,40)
   event('start-client');run('/etc/init.d/'+app,'start',t=160)
   gate('back','allowing',expected,146)
   run('/etc/init.d/firewall','reload');event('fw4-reload')
   gate('reloaded','allowing',expected,112)
 finally:
  if pingtest:
   (D/'ping-end').touch();pingproc.wait(timeout=7)
   event('ping:end',wall=time.time())
   report('ping.worker',pingproc.returncode,0)
   summarize_logs()
  end.set()
  try:
   if (D/'observer-pid').exists():os.kill(int((D/'observer-pid').read_text()),15)
  except ProcessLookupError:pass
  for th in observers:th.join(6)
def unique_port(port):
 return 'open' if reachable('127.0.0.1',port) else 'closed'
def special():
 full=['silent']*4
 if scene=='schedule':
  now=time.time();begin_at=int(now+64);finish=begin_at+25
  stamp=lambda val:time.strftime('%H:%M:%S',time.gmtime(val+8*3600))
  event('scheduled:plan',begin=begin_at,end=finish,offset='+08:00')
  guard(schedule_enabled=1,schedule_repeat='daily',schedule_start=stamp(begin_at),schedule_end=stamp(finish),schedule_utc_offset='+08:00')
  gate('before','allowing',expected,42)
  if time.time()>begin_at-4:raise RuntimeError('setup too late for timed test')
  time.sleep(max(0,begin_at-time.time()+1.25))
  gate('inside','blocked',full,6)
  s=snapshot('check-timer')
  report('schedule.reason','schedule'in s.get('block_reasons',[]),True)
  report('schedule.window',begin_at<time.time()<finish,True)
  time.sleep(max(0,finish-time.time()+.9))
  gate('after','allowing',expected,75)
  return
 if scene=='scope':
  guard(ipv6_protect=0)
  gate('opened','allowing',expected,112)
  flag('fail')
  gate('v4only','blocked',full[:2]+expected[2:],53)
  flag('');gate('good','allowing',expected,90)
  apply({'ipv6_protect':1,'sources4':['10.77.0.60/32']})
  gate('scope2','allowing',expected,84)
  flag('fail');gate('v6only','blocked',expected[:2]+full[2:],52)
  flag('');gate('restored','allowing',expected)
  return
 if scene=='exit':
  guard(exit_check=1,expected_exit4='9.9.9.9')
  gate('initial','allowing',expected,94)
  flag('wrong-exit');gate('mismatch','blocked',full,52);flag('');gate('correct','allowing',expected,90)
  return
 if scene=='manual':
  guard(boot_guard=0,client_auto_ports=0,passwall_watch=0,passwall_log_watch=0,socks_port=1070,proxy_ports=['1070'],proxy_client='passwall')
  gate('manual','allowing',expected,92)
  report('listener',unique_port(1070),'open')
  flag('fail');gate('outage','blocked',full,52)
  flag('');gate('online','allowing',expected,58);return
 if scene=='udp':
  guard(udp_check=1,udp_server='9.9.9.9',udp_query='one.test',udp_timeout=2)
  gate('udp-on','allowing',expected,80)
  flag('dns-off');gate('dns-stopped','blocked',full,67)
  flag('');gate('dns-restored','allowing',expected,100);return
 if scene=='observe':
  guard()
  gate('start','allowing',expected,88)
  time.sleep(18)
  proc=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','180'],O/'sender.log')
  try:
   for idx,conf in enumerate([dict(debug=1),dict(resource_monitor=1),dict(log_kib=128),dict(debug=0,resource_monitor=0)]):
    time.sleep(6);snapshot('before-edit'+str(idx));apply(conf);time.sleep(4)
    gate('edit'+str(idx),'allowing',expected,33)
  finally:
   (D/'stop').touch();proc.wait(timeout=12)
  trace=rows('sent')
  rec={x['tag']:x for x in rows('arrivals')}
  errors=[]
  for g in trace:
   found=[classify(r,[rec[r['tag']]]if r['tag']in rec else []) for r in g['probes']]
   if found!=expected:errors.append((g['n'],found))
  report('edits.interruptions',len(errors),0,str(errors[:6]))
  return
 if scene in ('rollback','cancel'):
  guard()
  gate('before','allowing',expected,78)
  original=run('uci','export','proxy_guard')
  apply({'mode':'monitor','boot_guard':0},'expiry' if scene=='rollback'else'cancel')
  time.sleep(6)
  restored=run('uci','export','proxy_guard')
  report('transaction.previous',restored==original,True)
  report('transaction.mode',run('uci','get','proxy_guard.main.mode'),'guard')
  gate('after','allowing',expected,90)
  return
 if scene=='service':
  guard();gate('initial','allowing',expected,84)
  run('/etc/init.d/proxy-guard','stop');time.sleep(14)
  snapshot('service-stop')
  report('service.stopped',sample('stop'),full)
  run('/etc/init.d/proxy-guard','start')
  gate('service-resumed','allowing',expected,86)
  apply({'enabled':0,'boot_guard':0});gate('off','off',expected)
  event('remove')
  if shutil.which('apk'):run('apk','--no-network','--repositories-file','/dev/null','del','luci-app-proxy-guard',t=110)
  else:run('opkg','remove','luci-app-proxy-guard',t=90)
  time.sleep(4)
  report('removed.exec',P('/usr/libexec/proxy-guard').exists(),False)
  report('removed.table','proxy_guard'in run('nft','list','tables'),False)
  report('removed.data',sample('removed'),expected)
  return
 raise ValueError(scene)
def normal(what,delay=80):
 end=clock()+delay
 while clock()<end:
  s=rpc()
  if s.get('enforcement')=='allowing' and (not s.get('fast_watch',{}).get('enabled') or s.get('fast_watch',{}).get('phase')=='normal'):
   snapshot(what);return
  time.sleep(1)
 snapshot(what+'-unexpected')
 raise RuntimeError('no stable normal observation')
def request_count(name,host='hb.pghb.app'):
 return [r for r in rows('https-begin') if r['flag']==name and r['host']==host]
def confirm_series(key,kind,failures,limit=32):
 (D/'count').write_text('0')
 flag(kind)
 until(lambda:len(request_count(kind))>=failures+2,limit,.3)
 time.sleep(.95)
 r=request_count(kind);flag('')
 report(key+'.fixture',sum(x['delay']>0 or x['status']!=200 for x in r),failures)
 report(key+'.live',sample(key),expected)
 obs=snapshot(key)
 report(key+'.state',obs.get('enforcement'),'allowing')
 start_at=r[0]['t']
 blocked=[a for a in rows('status')if a['t']>=start_at and a['value'].get('enforcement')=='blocked']
 report(key+'.observed_block_count',len(blocked),0)
 write('delays',label=key,requests=[round(a['t']-start_at,3)for a in r])
def focused():
 full=['silent']*4
 basic=dict(fast_wait_seconds=3,fast_stable_seconds=8)
 web=dict(check_mode='web',interval=5,timeout=2,fail_threshold=2,recover_threshold=2,targets=['https://one.test/health|204','https://two.test/health|204'])
 if scene in ('threshold','delay','tolerance'):
  threshold=3 if scene=='tolerance'else 2
  guard(public_hb_interval=4,public_hb_timeout=2,public_hb_fail=threshold,public_hb_recover=2,**basic)
  gate('start','allowing',expected,71)
  normal('ordinary')
  if scene=='delay':
   confirm_series('retry-one','timeout-once',1,49)
   confirm_series('retry-two','timeout-twice',2,53)
  else:confirm_series('transient','once' if threshold==2 else 'twice',threshold-1,37)
  time.sleep(1.0)
  flag('fail')
  until(lambda:len(request_count('fail'))>=threshold-1,26,.22)
  time.sleep(.9)
  s=snapshot('below-limit')
  report('below.still-online',s.get('enforcement'),'allowing')
  report('below.one-group',sample('still'),expected)
  gate('reached','blocked',full,27)
  failures=request_count('fail')
  report('reached.enough-failures',len(failures)>=threshold,True)
  cut=clock();flag('');gate('recovered','allowing',expected,80)
  report('recovered.cycles',len([r for r in request_count('')if r['t']>=cut])>=2,True)
  return
 if scene in ('webstrict','sensitive','compareweb'):
  if scene=='sensitive':basic.update(fast_stable_seconds=47)
  if 'reverse' in options:web['targets'].reverse()
  if scene=='compareweb':
   web.update(min_success=3,targets=web['targets']+['https://www.gstatic.com/generate_204|204','https://connectivity-check.ubuntu.com/|204'])
  elif scene=='webstrict':web.update(min_success=2)
  guard(**web,**basic)
  gate('start','allowing',expected,88)
  if scene=='sensitive':report('sensitive.entry',rpc().get('fast_watch',{}).get('phase'),'sensitive')
  else:normal('ordinary')
  flag('partial')
  gate('insufficient','blocked',full,48)
  report('insufficient.probed',len(request_count('partial','one.test'))>0,True)
  report('partial.alive',any(r['status']==204 for r in request_count('partial','two.test')),True)
  flag('');gate('all-back','allowing',expected,92)
  return
 if scene=='dnsudp':
  guard(udp_check=1,udp_server='9.9.9.9',udp_query='udp.test',udp_timeout=2,**basic)
  gate('start','allowing',expected,86);normal('ordinary')
  flag('udp-off');gate('udp-only','blocked',full,64)
  report('udp.detected',any(r['flag']=='udp-off' for r in rows('udp-check')),True)
  report('udp.http-up',any(r['status']==200 for r in request_count('udp-off')),True)
  flag('');gate('returned','allowing',expected,85)
  return
 if scene=='exitext':
  guard(exit_provider='text',exit_check=1,expected_exit4='9.9.9.9',timeout=2,**basic)
  gate('initial','allowing',expected,85);normal('ordinary')
  flag('ip-primary-timeout')
  until(lambda:len(request_count('ip-primary-timeout','4.ident.me'))>=2,38)
  gate('uses-backup','allowing',expected,10)
  flag('ip-both-timeout')
  until(lambda:len(request_count('ip-both-timeout','4.ident.me'))>=3,56)
  time.sleep(3);gate('lookup-unavailable','allowing',expected,8)
  flag('');time.sleep(9);gate('after-wait','allowing',expected,30)
  flag('wrong-exit');gate('wrong','blocked',full,49)
  flag('ip-both-timeout');time.sleep(21)
  gate('unresolved','blocked',full,11)
  flag('');gate('matched','allowing',expected,101)
  return
 if scene=='dualstage':
  guard(exit_provider='text',exit_check=1,expected_exit4='9.9.9.9',timeout=2,**basic)
  gate('init','allowing',expected,90);normal('ordinary')
  flag('ip-500')
  gate('server-error','blocked',full,51)
  report('error.no-fallback',len(request_count('ip-500','4.ident.me')),0)
  report('error.observed',len(request_count('ip-500','api.ipify.org'))>=2,True)
  flag('');gate('ok','allowing',expected,81)
  return
 return additional()
def check_lan(label):
 output=run(*LAN,'nslookup','echo.lab.example.net','10.77.0.1',strict=False,t=16)
 report(label+'.dns','9.9.9.20'in output,True,output[-150:])
 localname=run(*LAN,'nslookup','echo.test','10.77.0.1',strict=False,t=16)
 write('dns-baseline',label=label,answer=output[-195:],reserved=localname[-195:])
 resp=run(*LAN,'curl','-4','--max-time','4','-so','/dev/null','-w','%{http_code}','http://10.77.0.1/',strict=False,t=8)
 report(label+'.admin',resp in ('200','302','301','307','308'),True,resp[:65])
 for ipv,rip in [('4','10.77.0.1'),('6','fd77:88::1')]:
  output=run(*LAN,'ping','-'+ipv,'-c','1','-W','3',rip,strict=False,t=8)
  report(label+'.router-'+ipv,'1 received'in output or '1 packets received'in output,True,output[-100:])
def second():
 run('ip','netns','add','labtwo');run('ip','link','add','guest2','type','veth','peer','name','guest2a')
 run('ip','link','set','guest2a','netns','labtwo')
 run('ip','link','set','guest2','master','br-lan');run('ip','link','set','guest2','up')
 net=['ip','netns','exec','labtwo']
 for dev in ('lo','guest2a'):run(*net,'ip','link','set',dev,'up')
 run(*net,'ip','addr','add','10.77.0.60/24','dev','guest2a')
 run(*net,'ip','-6','addr','add','fd77:88::60/64','dev','guest2a','nodad')
 run(*net,'ip','route','replace','default','via','10.77.0.1');run(*net,'ip','-6','route','replace','default','via','fd77:88::1')
 return net
def additional():
 full=['silent']*4
 if scene in ('daybreak','overlap','flow','multiusers'):check_lan('online')
 if scene=='flow':
  guard()
  gate('start','allowing',expected,80);normal('ready')
  def stage(v):
   (D/'stage').write_text(v);event('phase:'+v)
  stage('online')
  t=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','established'],O/'existing.log')
  try:
   until(lambda:len(rows('established'))>=16,13)
   stage('pending');flag('fail')
   gate('cutoff','blocked',full,42)
   stage('cut');time.sleep(11)
   check_lan('isolated')
   stage('return');flag('');gate('healthy-again','allowing',expected,85)
   stage('back');time.sleep(8)
  finally:
   (D/'stop').touch();t.wait(timeout=8)
  rec={r['tag']for r in rows('arrivals')}
  for v in ['4','6']:
   for k in ['tcp','udp']:
    z=[r for r in rows('established')if r['v']==v and r['proto']==k]
    key=v+k
    report('control.warm.'+key,any(r.get('ok')and r['stage']=='online'for r in z),True)
    blocked=[r for r in z if r['stage']=='cut']
    report('blocked.sent.'+key,len(blocked)>1,True)
    report('blocked.receiver.'+key,sum(r['tag']in rec for r in blocked),0)
    report('blocked.echo.'+key,any(r.get('ok')for r in blocked),False)
    report('same.port.'+key,len(set(r['port']for r in z)),1)
  return
 if scene=='multiusers':
  peer=second()
  def other(name,way):
   a=json.loads(run(*peer,'python3','-Bu','/mnt/qa/guest/wire.py','secondary'+name,t=20))
   seen=rows('arrivals');found=[classify(r,seen)for r in a]
   write('samples',key='secondary'+name,probes=a,paths=found)
   report('second.'+name,found,way)
  other('base',expected)
  guard(sources4=['10.77.0.2/32'],sources6=['fd77:88::2/128'])
  gate('both','allowing',expected,91);other('before',expected)
  flag('fail');gate('focused','blocked',full,59)
  other('exempt',expected);check_lan('blocked')
  flag('');gate('both-again','allowing',expected,98)
  apply(dict(sources4=['10.77.0.60/32'],sources6=['fd77:88::60/128']))
  gate('first-free','allowing',expected,81)
  flag('fail');gate('other-cut','blocked',expected,58)
  other('cut',full);flag('');gate('final','allowing',expected);other('restored',expected)
  return
 if scene in ('autodetect','manualxy'):
  assert app in ('passwall','passwall2')
  selected=12180
  uci({'@global[0].node_socks_port':selected},app)
  run('/etc/init.d/'+app,'restart',t=210)
  until(lambda:reachable('127.0.0.1',selected)and not reachable('127.0.0.1',1070),90)
  time.sleep(7)
  report('nonstandard.client',sample('newport'),expected)
  before=hashlib.sha256(run('uci','export',app).encode()).hexdigest()
  if scene=='autodetect':guard(client_auto_ports=1,socks_port=1070,proxy_client='auto')
  else:guard(client_auto_ports=0,socks_port=selected,proxy_client=app,proxy_ports=[str(selected)])
  s=gate('dynamic','allowing',expected,92)
  client=s.get('client')or {}
  if isinstance(client,dict):
   report('client.detected-port',str(client.get('socks_port')),str(selected))
  flag('fail');gate('down','blocked',full,43)
  flag('');gate('again','allowing',expected,73)
  report('client.nochange',hashlib.sha256(run('uci','export',app).encode()).hexdigest(),before)
  return
 if scene in ('daybreak','overlap'):
  # Set the schedule to cross local midnight, retaining today's real clock.
  now=int(time.time());offset=-((now%86400)//900)*900
  if offset<-12*3600:offset+=86400
  off=('-'if offset<0 else '+')+'%02d:%02d'%(abs(offset)//3600,(abs(offset)//60)%60)
  stamp=lambda t:time.strftime('%H:%M:%S',time.gmtime(t+offset))
  weekdays=[str(time.gmtime(now+offset-86400).tm_wday+1)]
  finish=now+82
  event('schedule:overnight',now=now,offset=off,weekdays=weekdays,local=stamp(now),today=time.gmtime(now+offset).tm_wday+1,finish=finish)
  guard(schedule_enabled=1,schedule_repeat='weekdays',schedule_start='23:00:00',schedule_end=stamp(finish),schedule_utc_offset=off,schedule_weekdays=weekdays)
  time.sleep(12);s=gate('overnight','blocked',full,12)
  report('overnight.target','schedule'in s.get('block_reasons',[]),True)
  report('overnight.correct-day',time.time()<finish,True)
  check_lan('scheduled')
  if scene=='overlap':flag('fail')
  time.sleep(max(0,finish-time.time()+2))
  if scene=='overlap':
   s=gate('after-window','blocked',full,17)
   report('overlap.timedone','schedule' not in s.get('block_reasons',[]),True)
   flag('')
  gate('available','allowing',expected,104)
  return
 return lastchecks()
def lastchecks():
 if scene in ('textbad','textweb','textoff','textmanual','textgood'):
  cfg={'exit_check':int(scene!='textoff'),'exit_provider':'text','expected_exit4':'9.9.9.9'}
  if scene=='textweb':cfg.update(check_mode='web',targets=['https://one.test/health|204','https://two.test/health|204'])
  if scene=='textmanual':cfg.update(client_auto_ports=0,passwall_watch=0,boot_guard=0,passwall_log_watch=0,proxy_client='passwall')
  if 'short'in options:cfg['timeout']=2
  if 'standard'in options:cfg.update(fast_wait_seconds=15,fast_stable_seconds=60)
  guard(**cfg);s=gate('baseline','allowing',expected,99)
  if s.get('enforcement')!='allowing':return
  normal('pre-qualification',120)
  count=2 if 'repeat'in options else 1
  proc=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','360'],O/'sender.log')
  try:
   time.sleep(6)
   for i in range(count):
    name='trial'+str(i)
    a=clock();flag('ip-primary-timeout'if scene=='textgood'else'ip-both-timeout')
    for j in range(6):
     time.sleep(max(0, a+10*(j+1)-clock()))
     s=snapshot(name+'-after-'+str(j+1))
     report(name+'.access.'+str(j+1),s.get('enforcement'),'allowing')
     write('text-checks',trial=i,elapsed=clock()-a,status=s.get('enforcement'),phase=s.get('phase'),beat=(s.get('heartbeat')or{}).get('phase'),lookup=(s.get('exit_check')or{}).get('outcome'),mismatch=(s.get('exit_check')or{}).get('mismatch_pending'),reasons=s.get('block_reasons'),local=(s.get('fast_watch')or{}).get('gate_ok'))
    hits=[r for r in rows('https-begin')if r['t']>=a+3]
    successful=[r for r in hits if r['status']in (200,204)and r['host']in ('hb.pghb.app','one.test','two.test')and not r['delay']]
    report(name+'.http-up',len(successful)>=2,True)
    report(name+'.attempted-primary',sum(k['host']=='api.ipify.org'and k['delay']>0 for k in hits)>0,scene!='textoff')
    report(name+'.attempted-backup',sum(k['host']=='4.ident.me' for k in hits)>0,scene!='textoff')
    cut=[g for g in rows('sent')if g['start']>=a+5 and not any(k['echo']for k in g['probes'])]
    report(name+'.outages',len(cut),0)
    flag('');gate(name+'-resume','allowing',expected,99)
    normal(name+'-normal',120)
    time.sleep(6)
  finally:
   (D/'stop').touch();proc.wait(timeout=9)
  return
 if scene=='interval':
  guard(fast_stable_seconds=9)
  gate('ready','allowing',expected,83)
  normal('stable')
  proc=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','185'],O/'sender.log')
  try:
   time.sleep(9)
   for rate,delay in [(21,47),(2,19),(5,23)]:
    s=snapshot('previous'+str(rate));event('rate-prepare',rate=rate)
    apply({'public_hb_interval':rate})
    event('interval-applied',rate=rate)
    gate('live'+str(rate),'allowing',expected,24)
    time.sleep(delay)
    s=snapshot('end'+str(rate))
    report('live.state.'+str(rate),s.get('enforcement'),'allowing')
    report('live.saved.'+str(rate),run('uci','get','proxy_guard.main.public_hb_interval'),str(rate))
  finally:
   (D/'stop').touch();proc.wait(timeout=12)
  report('edits.traffic',sum(not r['echo']for g in rows('sent')for r in g['probes']),0)
  report('edits.stream',sum(not r.get('ok')for r in rows('keep')),0)
  return
 if scene=='settle':
  guard(fast_wait_enabled=0,fast_stable_enabled=0)
  gate('ready','allowing',expected,90)
  flag('fail')
  gate('cutoff','blocked',['silent']*4,58)
  time.sleep(5);t=clock();flag('')
  s=gate('revalidated','allowing',expected,82)
  report('validated',s.get('last_probe_ok'),True)
  rows_new=[r['status'] for r in rows('https')if r['t']>=t and r['host']=='hb.pghb.app']
  report('after.check',200 in rows_new,True)
  return
 raise RuntimeError('unregistered case')
if __name__=='__main__':
 if scene=='uitrack':
  expected=json.loads((D/'session-path').read_text())
  try:exercise()
  finally:diagnostics()
 else:
  try:
   expected,panel,app=setup()
   if scene not in ('calibrate','ui-live'):exercise()
  finally:diagnostics()

