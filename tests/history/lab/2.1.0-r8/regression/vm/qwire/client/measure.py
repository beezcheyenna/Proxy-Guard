if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from suite import *
import signal,re
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
nice=-int(options[6])
assert nice==0 and combo=='p2s' and scene=='tproxy'
def setwatch(tag):
 w=int(P('/var/run/proxy-guard/fast_watch.pid').read_text())
 wd=P('/proc')/str(w)
 assert w>5 and b'fast-watch.uc' in (wd/'cmdline').read_bytes()
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 start=time.monotonic()
 while True:
  tids=list(sorted(int(t.name) for t in (wd/'task').iterdir()))
  states=[]
  for tid in [w]+[x for x in tids if x!=w]:
   try:
    st=wd/'task'/str(tid)/'stat'
    a=st.read_text().rsplit(')',1)[1].split()
    assert int(a[37])==int(a[38])==0
    assert int(a[16])==nice==0
    z=st.read_text().rsplit(')',1)[1].split()
    assert z[19]==a[19] and int(z[16])==nice and int(z[37])==int(z[38])==0
    states.append([tid,int(a[16]),int(z[16]),int(z[37]),int(z[38])])
   except (FileNotFoundError,ProcessLookupError):continue
  if len(states)>=2 and len(states)==len(tids):break
  if time.monotonic()-start>2:raise AssertionError((w,states,tids))
  time.sleep(.008)
 write('priorities',phase=tag,main=w,nice=nice,states=states)
 return w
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

def notify(msg):
 print('LAT22 '+msg,flush=True)
 with open('/dev/console','w') as f:print('LAT22 '+msg,file=f,flush=True)
def one(rep,trace,offset):
 side=options[2]
 core,mids,pids=describe()
 plan=['core'] if side=='prev' else (['manager'] if mids else [])+['core']
 if scene=='allmgr':plan=['manager']
 if scene=='repeat':plan=['core']*4
 if scene=='jail':
  assert procstat(procstat(core)['ppid'])['exe']=='/sbin/ujail'
  plan=['manager'];mids=[procstat(core)['ppid']]
 if combo.startswith(('p2','pw','oc')) and side=='candidate':assert mids,'monitor not launched'
 if side=='candidate':
  assert core in pids and set(mids)<=set(pids)
  # An unrelated process must not be watched merely because its name or role matches.
  probe=sp.Popen(['/bin/sleep','10'])
  assert probe.pid not in pids
  t=fast()['trip'];probe.terminate();probe.wait()
  time.sleep(.35);assert fast()['trip']==t
  print('PASS unrelated exit and DNS-only exclusion')
 for i,kind in enumerate(plan):
  if i:
   s=wait_state('allowing',180 if scene=='standard' else 70);assert s.get('enforcement')=='allowing'
   if scene=='standard':
    gap=(time.monotonic_ns()-doc['exit_ns'])/1e9
    print('PASS revalidated under wait and stable policy',round(gap,3),'seconds')
   time.sleep(1.2)
   core2,_,pids=describe()
   if scene=='repeat':
    assert core!=core2; core=core2
   else: assert core==core2
  pid=core if kind=='core' else mids[0]
  trial=f'{rep:02d}-{kind}'
  path=O/(trial+'-measure.json')
  trip=fast().get('trip',0)
  print('begin trial',kind,pid,trip)
  delay=(109 if combo=='pwxr' else 234)+offset
  watcher=int(P('/var/run/proxy-guard/fast_watch.pid').read_text())
  assert pid in pids
  assert setwatch(trial)==watcher
  os.environ['QA_COLLISION']=str((rep+int(options[7]))%4)
  write('pretrial',trial=trial,core=core,managers=mids,pid=pid,bindings=pids,delay=delay,watcher=watcher,trace=trace)
  jobs=int(options[4])
  assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
  # Finite, CPU-only activity in a 3-vCPU disposable guest. No network, mounts or config.
  start=time.monotonic()+1.2
  work="import time,sys; start=float(sys.argv[1]); time.sleep(max(start-time.monotonic(),0)); a=time.monotonic(); n=0\nwhile time.monotonic()<start+1.48:\n n+=sum(range(15000))\nprint(a,time.monotonic(),time.process_time(),n>0)"
  jobs_active=[sp.Popen([sys.executable,'-B','-c',work,str(start)],stdout=sp.PIPE,text=True) for u in range(jobs)]
  time.sleep(max(0,start+.18-time.monotonic()))
  assert procstat(pid)['pid']==pid
  if trace:
   rec=(O/(trial+'-timeline.tsv')).open('w')
   tracer=sp.Popen(['/mnt/qa/guest/watch-time',str(watcher),str(pid),str(delay)],stdout=rec)
  with (O/(trial+'-stderr.txt')).open('w')as err:
   out=timed(['/mnt/qa/guest/bench'+P('/mnt/qa/version').read_text().strip(),str(pid),str(delay)],capture_output=True,text=True,timeout=14)
   print(out.stderr,file=err);print(out.returncode,out.stderr[-245:],out.stdout[:230]);path.write_text(out.stdout)
  if trace:
   tracecode=tracer.wait(timeout=4);rec.close()
   write('tracer',trial=trial,returncode=tracecode)
  time.sleep(.25)
  s=fast();print('after',s.get('holding'),s.get('trip'),s.get('last_process_exit'),s.get('lease_write'))
  setval=run('nft','list','set','inet','proxy_guard','service_ifaces',strict=False)
  print('gate',setval)
  write('after',trial=trial,kind=kind,rc=out.returncode,holding=s.get('holding'),trip=s.get('trip'),old=trip,last=s.get('last_process_exit'),lease=s.get('lease_write'),gate=setval)
  assert out.returncode==0
  if scene in ('busy','lock','shortlock'):
   doc=json.loads(path.read_text())
   assert doc['flush_ns']<next(e['ns'] for e in rows('contention') if e['action']=='unlocked' and e['target']==pid), 'revocation delayed until unlock'
  assert 'br-lan' not in setval and 'service_ifaces' in setval
  assert s.get('holding') and s.get('trip',0)>trip
  if side=='candidate':
   assert pid in pids and s['last_process_exit'][kind]
  if kind=='manager' and scene!='jail':assert procstat(core)
  if side=='candidate':
   doc=json.loads(path.read_text())
   assert all(q['sent']-q['last']>12 and q['end_tx']>doc['flush_ns']+130000000 for q in doc['paths'].values())
   ctr=run('nft','list','chain','inet','proxy_guard','decision')
   write('counters',trial=trial,lines=[l for l in ctr.splitlines() if 'proxy-guard:services' in l])
   assert any(re.search(r'packets [1-9]',l) for l in ctr.splitlines()if 'proxy-guard:services' in l)
   elapsed=(max(p['first_missing_tx'] for p in doc['paths'].values())-doc['exit_ns'])/1e6
   observed=[job.communicate(timeout=5)[0].strip() for job in jobs_active]
   write('cpu',trial=trial,jobs=jobs,start=start,info=observed)
   assert all(job.returncode==0 for job in jobs_active) and all('True' in result for result in observed)
   notify('OK %s pid=%d time=%.4fms flush=%.4fms trace=%d'%(trial,pid,elapsed,(doc['flush_ns']-doc['exit_ns'])/1e6,trace))
   print('PASS source still sending, WAN stopped, service drops counted')
 print('PASS forwarding and exit')


def runners(tag):
 for role in ('daemon','heartbeat_watch','supervisor','fast_watch'):
  record=P('/var/run/proxy-guard/'+role+'.pid')
  if not record.exists():continue
  try:
   pid=int(record.read_text())
   proc=P('/proc')/str(pid)
   t=(proc/'stat').read_text().rsplit(')',1)[1].split()
   sockets={}
   for f in (proc/'fd').iterdir():
    try:
     m=re.fullmatch(r'socket:\[(\d+)\]',os.readlink(f))
     if m:sockets[m.group(1)]=[int(f.name),next(z for z in (proc/'fdinfo'/f.name).read_text().splitlines() if z.startswith('flags:')).split()[1]]
    except FileNotFoundError:pass
   nls=[]
   for z in (proc/'net/netlink').read_text().splitlines()[1:]:
    a=z.split()
    if a[-1] in sockets and int(a[1])==12:nls.append([*sockets[a[-1]],a[-1],a[2],a[3],a[4],a[-2]])
   write('runner',tag=tag,role=role,pid=pid,started=t[19],children=int(t[13])+int(t[14]),self_ns=clock_ns(pid),stamp=time.monotonic_ns(),hz=os.sysconf('SC_CLK_TCK'),nice=int(t[16]),sockets=sorted(nls))
   assert int(t[16])==0
  except (OSError,StopIteration,ValueError) as exc:write('runner_issue',tag=tag,role=role,why=str(exc))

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
 def cpuinfo():
  return list(map(int,P('/proc/stat').read_text().splitlines()[0].split()[1:9]))
 def sched():
  results=[]
  for d in (wd/'task').iterdir():
   try:
    e=(d/'stat').read_text().rsplit(')',1)[1].split()
    results.append((int(d.name),int(e[16]),int(e[37]),int(e[38])))
   except OSError:pass
  return results
 runners(label+'-first')
 tasks0=sched();load0=cpuinfo()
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
 load1=cpuinfo();tasks1=sched()
 runners(label+'-last')
 delta=[b-a for a,b in zip(load0,load1)]
 busy=100*(1-(delta[3]+delta[4])/sum(delta))
 write('scheduler',label=label,process=w,first=tasks0,last=tasks1,busy=busy,delta=delta)
 assert tasks0 and tasks1 and all(z[1:] == (nice,0,0) for z in tasks0+tasks1), (tasks0,tasks1)
 assert last[1]==init[1] and int(P('/var/run/proxy-guard/fast_watch.pid').read_text())==w
 gate='br-lan' in run('nft','list','set','inet','proxy_guard','service_ifaces')
 stable=sum(not r['holding'] and r['trip']==before['trip'] for r in samples)
 peak={}
 for x in samples:
  for k,v in x['tids'].items():peak[k]=max(peak.get(k,0),v)
 for k,v in samples[0]['tids'].items():peak[k]-=v
 (O/('cpu-'+label+'.json')).write_text(json.dumps(samples))
 a=dict(label=label,watcher=w,core=pid,span_ns=span,cpu_ns=total,ticks=last[0]-init[0],percent=100*total/span,thread_observed_percent=100*sum(peak.values())/span,workers=len(peak),stable=stable,samples=len(samples),watch=before['pid_watch'],gate=gate)
 write('overhead',**a)
 print('CPU RESULTS',a,flush=True)
 assert gate and stable==len(samples)

def compare_cpu():
 pid,mids,ids=describe()
 assert pid in ids and fast()['pid_watch']['cores']>0
 cpu_check(pid,'idle')
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 start=time.monotonic()+1.5
 work="import sys,time;start=float(sys.argv[1]);time.sleep(max(0,start-time.monotonic()));n=0;a=time.monotonic()\nwhile time.monotonic()<start+42:\n n+=sum(range(15000))\nprint(a,time.monotonic(),time.process_time(),n>0)"
 procs=[sp.Popen([sys.executable,'-B','-c',work,str(start)],stdout=sp.PIPE,text=True) for n in range(6)]
 time.sleep(max(0,start+.8-time.monotonic()))
 try:
  cpu_check(pid,'loaded')
 finally:
  seen=[p.communicate(timeout=6)[0].strip() for p in procs]
  write('cpuload',jobs=len(procs),info=seen)
  assert all(p.returncode==0 for p in procs) and all('True' in item for item in seen)
 assert describe()[0]==pid
 time.sleep(3)

def main():
 assert scene in ['ss','tproxy'] and options[2]=='candidate'
 panel,app=begin()
 assert (scene,app) in [('ss','passwall'),('tproxy','passwall2')]
 bench_net()
 run("nft","add table inet lab_measure; add set inet lab_measure healthy_ifaces { type ifname; timeout 15s; }")
 assert 'healthy_ifaces' in run('nft','list','table','inet','lab_measure')
 assert 'chain' not in run('nft','list','table','inet','lab_measure')
 assert options[4] in ('0','6')
 setwatch('startup')
 runners('startup')
 if options[5]=='power':compare_cpu()
 count=int(options[3])
 assert 1<=count<=14
 for rep in range(count):
  notify('round %d of %d'%(rep+1,count))
  if rep:
   run('/etc/init.d/'+app,'restart',t=150)
   time.sleep(4)
   s=wait_state('allowing',90)
   assert s.get('enforcement')=='allowing',s.get('reason')
   time.sleep(2)
  one(rep,True,0)
 runners('end')
 notify('all passed')
try:main()
finally:diagnostics()
