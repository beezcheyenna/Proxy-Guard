"""Read-only observation inside ephemeral lab routers. No network control or external destinations."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,hashlib,json,subprocess as sp,threading,signal,time,re,shutil,traceback
from wire import O,D,clock,write,Path as P
assert O.is_mount() and P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
root=P('/var/run/proxy-guard')
end=threading.Event()
def read(path):
 try:return P(path).read_text(errors='replace')
 except OSError:return ''
def fail(where):
 write('logger-errors',stream=where,detail=traceback.format_exc()[-380:])
def spawn(fn):
 def guarded():
  try:fn()
  except Exception:fail(fn.__name__)
 th=threading.Thread(target=guarded,daemon=True);th.start();return th
def file_watch():
 names='status.json fast.json heartbeat.json heartbeat-progress.json heartbeat-health.json health-intent.json health-result.json worker-health.json supervision.json pw-decision.json pw-set-change pw-full-request pw-full-busy pw-scope-change pw-watch-request pw-watch-ready pw-watch-unverified pw-watch-socket.json control-generation schedule-poll health-poll fast-poll heartbeat-poll recovery-hold.json diagnostic.json diagnostics.json resources.json'.split()
 last={};stream={};lastscan=0
 private=re.compile('token|password|secret|auth|cookie|privkey|private_key|^key$|subscription',re.I)
 def safe(v):
  if isinstance(v,dict):return {k:safe(w) for k,w in v.items() if not private.search(k)}
  if isinstance(v,list):return [safe(w) for w in v]
  return v
 while not end.is_set():
  start=clock()
  if start-lastscan>=1:
   lastscan=start
   try:
    for f in root.iterdir():
     if f.name.endswith('.json') and re.search('metric|resource|diagno',f.name) and f.name not in names:names.append(f.name)
   except OSError:pass
  for name in names:
   p=root/name
   try:
    st=p.stat();key=(st.st_ino,st.st_size,st.st_mtime_ns)
   except OSError:
    if last.pop(name,None):write('state-history',name=name,removed=True)
    continue
   if last.get(name)==key:continue
   try:raw=p.read_text()
   except OSError:continue
   last[name]=key
   try:v=safe(json.loads(raw)) if name.endswith('.json') else raw.strip()
   except Exception:
    write('logger-errors',stream=name,detail='incomplete json, retry');last.pop(name,None);continue
   if isinstance(v,dict) and name in ('status.json','fast.json','heartbeat.json','pw-decision.json'):
    write('state-index',name=name,**{k:v[k] for k in ('passwall_elements_since','passwall_path_pending','passwall_probe_after','updated','scope_change','change','closed','updated_uptime','probe_waiting','started_uptime','last_success','last_probe_ok','successes','failures','phase','holding','gate_pending','gate_ok','blocked','reason','lease_write','passwall_lock','schedule_prearmed','schedule_recheck','applied_expires','next_probe','trip','last_ok','allowed','checked_uptime') if k in v})
   # Exact sampled state after removal of sensitive fields, expressed as a reversible top-level delta.
   if isinstance(v,dict):
    old=stream.get(name,{})
    write('state-history',name=name,ns=st.st_mtime_ns,delta={k:x for k,x in v.items() if k not in old or x!=old[k]},unset=[k for k in old if k not in v],initial=name not in stream)
    stream[name]=v
   else:write('state-history',name=name,ns=st.st_mtime_ns,value=v)
  end.wait(max(.008,.05-(clock()-start)))
def locks():
 last=None;prev=clock();heartbeat=0;worst=0;count=0;tracked={}
 while not end.is_set():
  now=clock();count+=1;worst=max(worst,now-prev);prev=now
  for f in ['/var/run/fw4.lock','/var/lock/proxy-guard-split.lock','/var/lock/passwall.lock','/var/lock/proxy-guard-fast.lock','/var/lock/proxy-guard.lock']:
   try:s=os.stat(f)
   except OSError:continue
   tracked[(os.major(s.st_dev),os.minor(s.st_dev),s.st_ino)]=f
  holding=[]
  for line in read('/proc/locks').splitlines():
   part=line.replace('->','').split()
   if len(part)<6:continue
   try:
    a,b,c=part[5].split(':');name=tracked.get((int(a,16),int(b,16),int(c)))
   except ValueError:continue
   if not name:continue
   pid=part[4];comm=read('/proc/'+pid+'/comm').strip()
   script=[z.rsplit('/',1)[-1] for z in read('/proc/'+pid+'/cmdline').split('\0') if z.startswith('/usr/lib/proxy-guard/') and z.endswith(('.lua','.uc','.sh'))]
   holding.append([name,part[3],pid,comm,script,'->'in line])
  if holding!=last or now-heartbeat>=1:
   write('locks',holders=holding,worst_ms=round(worst*1000,2),n=count,clock=now)
   last=holding;heartbeat=now;worst=0;count=0
  end.wait(.024)
def load():
 while not end.is_set():
  write('router-load',wall=time.time(),uptime=read('/proc/uptime').strip(),cpu=read('/proc/stat').splitlines()[:4],mem=read('/proc/meminfo').splitlines()[:6],load=read('/proc/loadavg').strip(),pressure=[read('/proc/pressure/'+x) for x in ('cpu','io','memory')],net=read('/proc/net/dev').splitlines(),free=shutil.disk_usage(O).free)
  end.wait(1)
def logs():
 offsets={}
 while True:
  for base,pat in [(root,'*.jsonl'),(P('/tmp/log'),'passwall*.log'),(D/'panel','*.log'),(P('/tmp/etc/passwall'),'**/*.log')]:
   for f in base.glob(pat):
    if not f.is_file() or f.is_symlink():continue
    try:
     st=f.stat();key=str(f);ino,off=offsets.get(key,(0,0))
     if ino!=st.st_ino or off>st.st_size:off=0
     if off==st.st_size:continue
     with f.open('rb') as inp:inp.seek(off);data=inp.read()
     if not data:continue
     data=data.decode('utf-8','replace')
     data=re.sub(r'(?im)^.*(?:apiToken|Bearer |private.key|password|subscription.?url|ss://|vless://|vmess://|/sub/).*$','[redacted]',data)
     with (O/('journal-'+key.strip('/').replace('/','_'))).open('a')as out:out.write(data)
     offsets[key]=(st.st_ino,st.st_size)
    except OSError:continue
  if end.is_set():break
  end.wait(.45)
def traffic():
 procs=[]
 for dev in ('lqa','wqa'):
  # An existing veth can still be administratively down. Check flags and tcpdump readiness.
  flags=P('/sys/class/net')/dev/'flags'
  cap=O/(dev+'-capture.log')
  attempts=0
  while not end.is_set():
   if not (int(read(flags).strip() or '0',0)&1):
    end.wait(.08)
    continue
   attempts+=1
   with cap.open('ab')as log:
    p=sp.Popen(['tcpdump','-i',dev,'-n','-s','128','-U','-w',str(O/(dev+'.pcap')),'icmp or icmp6 or port 53 or port 8443 or port 23456 or port 443'],stdout=log,stderr=log)
   for _ in range(50):
    if p.poll() is not None or 'listening on '+dev in read(cap):break
    time.sleep(.05)
   if p.poll() is None:
    if not 'listening on '+dev in read(cap):
     p.terminate();p.wait(timeout=5)
    else:
     write('capture-start',dev=dev,pid=p.pid,attempt=attempts)
     procs.append(p)
     break
   write('capture-start',dev=dev,error=p.returncode,attempt=attempts)
   if attempts>=6:raise RuntimeError('tcpdump could not start on '+dev)
   end.wait(.25)
  if end.is_set():break
 if len(procs)==2 and all(p.poll() is None for p in procs):P('/tmp/pair-capture-ready').touch()
 end.wait()
 for p in procs:
  if p.poll() is None:p.send_signal(signal.SIGINT)
  write('pcap-exit',pid=p.pid,code=p.wait(timeout=7))
threads=[spawn(f) for f in [file_watch,locks,load,logs,traffic]]
write('trace',event='begin',wall=time.time(),proc_locks=P('/proc/locks').exists())
P('/tmp/pair-tracing').touch()
while not P('/tmp/pair-stop').exists():time.sleep(.15)
end.set()
for th in threads:th.join(9)
write('trace',event='finish',wall=time.time(),threads_alive=sum(t.is_alive()for t in threads))
P('/tmp/pair-closed').touch()
