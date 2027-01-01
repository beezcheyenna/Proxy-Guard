if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from suite import *
import signal,re
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
def fast():
 try:return json.loads(P('/var/run/proxy-guard/fast.json').read_text())
 except (FileNotFoundError,ValueError):return {}
def ps():
 result=[]
 for d in P('/proc').glob('[0-9]*'):
  try:
   a=(d/'cmdline').read_bytes().strip(b'\0').split(b'\0')
   args=[s.decode(errors='replace')for s in a]
   if not any(x in ' '.join(args[:3]) for x in ('monitor.sh','openclash_watchdog','mihomo','clash_meta','/xray','/sing-box','/sslocal','/naive','/hysteria','fast-watch.uc')):continue
   st=(d/'stat').read_text().rsplit(')',1)[1].split()
   result.append(dict(pid=int(d.name),ppid=int(st[1]),start=int(st[19]),exe=os.readlink(d/'exe'),args=args[:4]))
  except (OSError,ValueError):pass
 return result
def begin():
 topo()
 if scene in ('hy','ss','naive'):
  import peers
  panel=peers.protocols()
  peers.client(scene);app='passwall'
  time.sleep(7)
 else:
  panel=Panel()
  spec=panel.add(18341,'vless','tcp',False)
  app=client(combo,spec,'tun' if scene=='tun' else 'tproxy' if scene=='tproxy' else 'redirect')
 time.sleep(5)
 print('apps',ps(),flush=True)
 print('pre',sample('pre'),flush=True)
 if scene=='standard':guard(fast_wait_seconds=15,fast_stable_seconds=60)
 elif scene in ('busy','lock','shortlock','allmgr'):
  guard(fast_wait_enabled=1,fast_wait_seconds=4,fast_stable_enabled=0,passwall_log_watch=0,public_hb_interval=3,public_hb_timeout=2,public_hb_fail=2,public_hb_recover=1,passwall_trigger='all' if scene=='allmgr' else 'any')
 else:guard(fast_wait_enabled=0,fast_stable_enabled=0,passwall_log_watch=0,public_hb_interval=3,public_hb_timeout=2,public_hb_fail=2,public_hb_recover=1)
 s=wait_state('allowing',180 if scene=='standard' else 68)
 if s.get('enforcement')!='allowing':raise RuntimeError((s.get('block_reasons'),s.get('reason'),s.get('phase')))
 time.sleep(2)
 print('ready',ps(),fast().get('identities'),fast().get('pid_watch'),flush=True)
 print('sets',run('nft','list','set','inet','proxy_guard','service_ifaces'))
 print('passing',sample('passing'),flush=True)
 return panel,app
def procstat(pid):
 d=P('/proc')/str(pid)
 st=(d/'stat').read_text().rsplit(')',1)[1].split()
 return dict(pid=pid,start=int(st[19]),ppid=int(st[1]),exe=os.readlink(d/'exe'))
def describe():
 s=fast()
 pin=re.search(r'/proc/(\d+)(?:/cmdline)?:(\d+)',s['identities']['tcp'])
 pid=int(pin[1]);p=procstat(pid);assert int(pin[2])==p['start'] and p['exe'].split('/')[-1] in ('xray','sing-box','mihomo','clash_meta','mihomo-meta','mihomo-alpha','sslocal','hysteria','naive')
 parent=p['ppid']
 if parent>1:print('parent',procstat(parent),(P('/proc')/str(parent)/'cmdline').read_bytes()[:192])
 mids=[x['pid']for x in ps() if x['ppid']==1 and len(x['args'])==2 and x['args'][1]in ['/usr/share/passwall/monitor.sh','/usr/share/passwall2/monitor.sh','/usr/share/openclash/openclash_watchdog.sh']]
 w=int(P('/var/run/proxy-guard/fast_watch.pid').read_text())
 pids=[]
 for inf in P('/proc/%d/fdinfo'%w).iterdir():
  try:
   m=re.search('^Pid:\\s*(\\d+)',inf.read_text(),re.M)
   if m:pids.append(int(m[1]))
  except FileNotFoundError:pass
 dns={int(i) for i in re.findall(r'/proc/(\d+)',s['identities'].get('dns') or '')}
 proxy={int(i) for role in ['tcp','udp'] for i in re.findall(r'/proc/(\d+)',s['identities'].get(role) or '')}
 assert not (dns-proxy).intersection(pids),'DNS-only process bound'
 print('watches',pids,'core',p,'managers',mids,'state',s.get('pid_watch'))
 write('watch',watcher=w,core=p,bindings=pids,managers=mids,info=s.get('pid_watch'),trip=s.get('trip'),dns=s['identities'].get('dns'))
 return pid,mids,pids
def bench_net():
 for af,local,via,src in [('-4','10.98.0.2/32','10.88.0.2','10.77.0.2'),('-6','fd98::2/128','fd88::2','fd77:88::2')]:
  run('ip','-n','labwan',af,'addr','add',local,'dev','lo')
  run('ip',af,'route','replace',local,'via',via,'dev','wqa')
  dest=local.split('/')[0]
  print('before-lan',af,run('ip','-n','lablan',af,'route','get',dest,strict=False))
  print('return',af,run('ip',af,'route','get',src,'from',dest,'iif','wqa',strict=False))
  gateway='10.77.0.1' if af=='-4' else 'fd77:88::1'
  run('ip','-n','lablan',af,'route','replace',local,'via',gateway,'dev','lqa1','src',src)
  print('route',af,run('ip',af,'route','get',dest,'from',src,'iif','br-lan',strict=False))
  print('reply',af,run('ip','-n','labwan',af,'route','get',src,'from',dest,strict=False))
  print('ping',af,run(*LAN,'ping6' if af=='-6' else 'ping','-W','1','-c','1',dest,strict=False)[-86:])
def timed(*args,**kw):
 import fcntl
 if scene not in ('busy','lock','shortlock'):return sp.run(*args,**kw)
 name='/var/lock/proxy-guard-fast.lock' if scene=='busy' else '/var/run/fw4.lock'
 length=1.85 if scene in ('busy','lock') else .78
 target=int(args[0][1]); delay=(int(args[0][2])+180)/1000
 assert name.startswith('/var') and P(name).exists() and O.is_mount()
 def snap(action):
  s=fast()
  write('contention',target=target,action=action,ns=time.monotonic_ns(),trip=s.get('trip'),holding=s.get('holding'),pending=s.get('gate_pending'),lease=s.get('lease_write'),dead=s.get('last_process_exit'),watch=s.get('pid_watch'))
 with open(name,'r') as fd:
  fcntl.flock(fd,fcntl.LOCK_EX)
  start=time.monotonic()
  snap('locked')
  p=sp.Popen(*args,stdout=sp.PIPE,stderr=sp.PIPE,text=True)
  while time.monotonic()<start+length+delay:
   snap('wait')
   time.sleep(.03)
  fcntl.flock(fd,fcntl.LOCK_UN)
  snap('unlocked')
  a,b=p.communicate(timeout=12)
  snap('end')
  if scene=='busy':time.sleep(.85)
  return sp.CompletedProcess(args[0],p.returncode,a,b)
def file_update(core,targets):
 side_check=options[2]=='candidate'
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 proc=procstat(core);src=P(proc['exe'])
 assert core in targets and src in (P('/usr/bin/xray'),P('/usr/bin/sing-box')) and src.is_file()
 assert (src.parent/'xray').parent==P('/usr/bin')
 def take(tag):
  w=int(P('/var/run/proxy-guard/fast_watch.pid').read_text());pids=[]
  for f in P('/proc/%d/fdinfo'%w).iterdir():
   try:
    m=re.search('^Pid:\\s*(\\d+)',f.read_text(),re.M)
    if m:pids.append(int(m[1]))
   except FileNotFoundError:pass
  x=fast()
  gate='br-lan' in run('nft','list','set','inet','proxy_guard','service_ifaces',strict=False)
  write('update',tag=tag,pids=pids,info=x.get('pid_watch'),core=core,exe=os.readlink('/proc/%s/exe'%core) if P('/proc/%s'%core).exists()else None,trip=x.get('trip'),holding=x.get('holding'),tcp=x.get('tcp'),gate=gate,lease=x.get('lease_write'),ids=x.get('identities',{}).get('tcp'),last=x.get('last_process_exit'))
  return gate
 assert take('baseline')
 imagehash=hashlib.sha256(src.read_bytes()).hexdigest()
 with tempfile.NamedTemporaryFile(dir=src.parent,delete=False,prefix='qa-update.') as tf:
  tmp=P(tf.name)
 shutil.copy2(src,tmp)
 assert hashlib.sha256(tmp.read_bytes()).hexdigest()==imagehash
 os.replace(tmp,src)
 write('replacement',name=src.name,sha=imagehash,unchanged=hashlib.sha256(src.read_bytes()).hexdigest()==imagehash)
 print('PASS identical on-disk replacement',proc,flush=True)
 for i in range(22):
  time.sleep(.42)
  gate=take('settle')
 if gate and not fast().get('holding') and procstat(core)['start']==proc['start']:
  before=fast()
  if side_check:assert before['pid_watch']['cores'] and before['pid_watch']['error']==0
  out=sp.run(['/mnt/qa/guest/bench',str(core),'260'],capture_output=True,text=True,timeout=12)
  if out.stdout:(O/'core-measure.json').write_text(out.stdout)
  time.sleep(.4)
  now=take('after')
  if side_check:
   x=fast();assert not now and x['holding'] and x['trip']>before['trip'] and x['last_process_exit']['core']
   assert 'packets ' in run('nft','list','chain','inet','proxy_guard','decision')
  print('UPDATE core',core,'before',before.get('pid_watch'),'result',out.returncode,'after',fast().get('last_process_exit'))
  assert out.returncode==0
 else:
  print('UPDATE state closed after replacement')
  assert combo.startswith('p2') and not gate and fast()['holding']
 print('PASS update scenario collected')
def cycle_guard(app,core):
 seen=[]
 def sample_proc(event):
  s=fast();c=P('/var/run/proxy-guard/fast_watch.pid')
  try:
   w=int(c.read_text())
   dirs=P('/proc/%d'%w)
   fds=list((dirs/'fdinfo').iterdir())
   pids=[]
   for f in fds:
    try:
     m=re.search('^Pid:\\s*(\\d+)',f.read_text(),re.M)
     if m:pids.append(int(m[1]))
    except FileNotFoundError:pass
   nthreads=len(list((dirs/'task').iterdir()))
  except (OSError,ValueError):return
  record=dict(event=event,watcher=w,info=s.get('pid_watch'),pids=sorted(pids),fds=len(fds),threads=nthreads,holding=s.get('holding'),trip=s.get('trip'),last=s.get('last_process_exit'),lease=(s.get('lease_write') or {}).get('result'),phase=s.get('phase'),gate='br-lan' in run('nft','list','set','inet','proxy_guard','service_ifaces',strict=False))
  write('cycle',**record)
  return record
 if scene=='modes':
  for i in range(2):
   before=sample_proc('before')
   apply({'mode':'monitor'})
   until(lambda:'table inet proxy_guard' not in run('nft','list','tables'),50)
   time.sleep(2.5)
   m=sample_proc('monitor')
   assert not m['gate'] and core in m['pids']
   apply({'mode':'guard'})
   live=wait_state('allowing',90)
   assert live.get('enforcement')=='allowing'
   time.sleep(2)
   r=sample_proc('guard')
   assert r['gate'] and core in r['pids']
  print('PASS monitor and guard twice')
 if scene=='restart':
  for index in range(2):
   before=sample_proc('before')
   assert core in before['pids'] and before['gate']
   if app not in ('homeproxy','nikki','openclash'):raise ValueError(app)
   q=sp.Popen(['/etc/init.d/'+app,'restart'],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
   stop=time.monotonic()+125
   dropped=False;ready=False
   while time.monotonic()<stop:
    r=sample_proc('restart')
    if not r:time.sleep(.1);continue
    if not r['gate']:dropped=True
    if dropped and q.poll()==0 and r['gate'] and r['holding']==False and core not in r['pids'] and r['pids']:
     ready=True;break
    time.sleep(.23)
   q.wait(timeout=15)
   write('restart',n=index,old=core,ran=q.returncode,dropped=dropped,ready=ready)
   assert q.returncode==0 and dropped and ready
   time.sleep(2)
   newcore,mm,pp=describe()
   assert newcore!=core and core not in pp and newcore in pp
   core=newcore
  print('PASS two client restarts')
 latest=sample_proc('stable')
 steady=latest['trip']
 for i in range(80):
  z=sample_proc('observe')
  if z:seen.append(z)
  time.sleep(.82)
 stable=[k for k in seen if k['gate'] and not k['holding'] and k['trip']==steady and core in k['pids']]
 write('steady',samples=len(seen),stable=len(stable),pid=core,maxfd=max(k['fds'] for k in seen),minfd=min(k['fds'] for k in seen),peak=max(k['threads'] for k in seen))
 print('OBSERVED steady',len(stable),'of',len(seen))
 print('PASS cycle evidence collected')
def clock_ns(pid):
 return time.clock_gettime_ns(((~pid)<<3)|2)
def cpu_check(pid,label):
 w=int(P('/var/run/proxy-guard/fast_watch.pid').read_text())
 wd=P('/proc')/str(w)
 def ticks():
  t=(wd/'stat').read_text().rsplit(')',1)[1].split()
  return int(t[11])+int(t[12]),int(t[19])
 before=fast()
 assert not before['holding']
 init=ticks()
 start=time.monotonic_ns()
 cpu=clock_ns(w)
 samples=[]
 for i in range(401):
  x=fast();now=time.monotonic_ns()
  vals={}
  for task in (wd/'task').iterdir():
   if task.name==str(w):continue
   try:vals[task.name]=int((task/'schedstat').read_text().split()[0])
   except (OSError,ValueError,IndexError):pass
  samples.append(dict(t=now,tids=vals,trip=x.get('trip'),holding=x.get('holding'),watch=x.get('pid_watch')))
  if i<400:time.sleep(max(0,(start+(i+1)*100000000-time.monotonic_ns())*1e-9))
 total=clock_ns(w)-cpu
 span=time.monotonic_ns()-start
 last=ticks()
 assert last[1]==init[1] and int(P('/var/run/proxy-guard/fast_watch.pid').read_text())==w
 gate='br-lan' in run('nft','list','set','inet','proxy_guard','service_ifaces')
 stable=sum(not r['holding'] and r['trip']==before['trip'] for r in samples)
 peak={}
 for x in samples:
  for k,v in x['tids'].items():peak[k]=max(peak.get(k,0),v)
 for k,v in samples[0]['tids'].items():peak[k]-=v
 (O/'cpu-series.json').write_text(json.dumps(samples))
 a=dict(label=label,watcher=w,core=pid,span_ns=span,cpu_ns=total,ticks=last[0]-init[0],percent=100*total/span,thread_observed_percent=100*sum(peak.values())/span,workers=len(peak),stable=stable,samples=len(samples),watch=before['pid_watch'],gate=gate)
 write('overhead',**a)
 print('CPU RESULTS',a,flush=True)
 assert gate and stable==len(samples)
def main():
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 panel,app=begin()
 bench_net()
 pid,mids,ids=describe();initial=procstat(pid)
 assert pid in ids
 if options[2]=='candidate':
  watch=fast()['pid_watch']
  assert watch['exit_flags']>0 and (watch['tunnels']==1 if scene=='tun' else watch['tunnels']==0),watch
 assert scene=='tun'
 cpu_check(pid,options[2])

 assert app=='nikki' and any(re.search(r'^iff:\s+nikki$',f.read_text(),re.M) for f in P('/proc/%d/fdinfo'%pid).iterdir() if f.exists())
 s=fast();initial_trip=s['trip']
 assert ':tun:nikki:' in str(s['identities'])
 run('ip','link','add','pg5test','type','veth','peer','name','pg5peer')
 run('ip','link','set','dev','pg5test','up')
 run('ip','link','set','dev','pg5test','down')
 run('ip','link','del','pg5test')
 time.sleep(1.2)
 s=fast()
 assert not s['holding'] and s['trip']==initial_trip and 'br-lan' in run('nft','list','set','inet','proxy_guard','service_ifaces')
 write('link-test',action='foreign',before=initial_trip,after=s['trip'],gate=True)
 def routing(tag):
  rows=[]
  for fam in ['-4','-6']:
   routes=json.loads(run('ip','-j',fam,'route','show','table','all'))
   rules=json.loads(run('ip','-j',fam,'rule','show'))
   for r in routes:
    if r.get('dev')=='nikki' and r.get('dst')in ('default','0.0.0.0/0','::/0') and str(r.get('table','')).isdigit():
     rows.append((fam,str(r['table'])))
   f=fast()
   write('policy',action=tag,family=fam,routes=[r for r in routes if r.get('dev')=='nikki'],rules=[r for r in rules if 'fwmark' in r],holding=f.get('holding'),error=f.get('client_error'),trip=f.get('trip'),trigger=f.get('last_tunnel_down'),pid=pid,same=procstat(pid)==initial)
  return set(rows)
 prior=routing('before')
 print('POLICY before',sorted(prior),flush=True)
 out=sp.run(['/mnt/qa/guest/cut-link' ,str(pid),'280'],capture_output=True,text=True,timeout=14)
 (O/'link-timings.json').write_text(out.stdout)
 print('LINK',out.returncode,out.stderr[-160:],out.stdout[:235],flush=True)
 assert out.returncode==0
 assert procstat(pid)==initial
 for i in range(100):
  s=fast()
  if s.get('holding') and s.get('trip',0)>initial_trip:break
  time.sleep(.03)
 gate='br-lan' in run('nft','list','set','inet','proxy_guard','service_ifaces')
 write('link-test',action='down',pid=pid,gate=gate,trip=s.get('trip'),holding=s.get('holding'),cause=s.get('lease_write'),event=s.get('last_tunnel_down'),active=procstat(pid)==initial)
 assert not gate and s.get('holding') and s.get('trip',0)>initial_trip and (options[2]=='prev' or s.get('last_tunnel_down')),s.get('lease_write')
 time.sleep(6.6)
 assert procstat(pid)==initial
 assert 'br-lan' not in run('nft','list','set','inet','proxy_guard','service_ifaces')
 routing('down')
 run('ip','link','set','dev','nikki','up')
 time.sleep(10)
 current=routing('up')
 missing=prior-current
 print('POLICY after up',sorted(current),'MISSING',sorted(missing),'holding',fast().get('holding'),fast().get('client_error'),flush=True)
 if missing:
  assert fast().get('holding') and 'br-lan' not in run('nft','list','set','inet','proxy_guard','service_ifaces')
  for family,table in sorted(missing):
   assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
   assert table.isdigit() and int(table)>0 and int(table)not in (253,254,255) and family in ('-4','-6')
   run('ip',family,'route','add','default','dev','nikki','table',table)
  assert routing('repair')==prior
 repair_t=time.monotonic()
 a=wait_state('allowing',75)
 routing('recheck')
 write('link-test',action='restored',elapsed=time.monotonic()-repair_t,missing=sorted(missing),state=a.get('enforcement'),holding=fast().get('holding'),pid=pid,same=procstat(pid)==initial)
 assert a.get('enforcement')=='allowing' and not fast().get('holding')
 print('PASS active proxy, TUN down, no unrelated event, revalidated and restored')
try:main()
finally:diagnostics()
