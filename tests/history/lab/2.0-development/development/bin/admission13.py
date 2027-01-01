if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,json,subprocess as sp,time,shutil,threading,concurrent.futures,re,hashlib,collections
w=P(os.environ['W']);out=P(os.environ['out']);tag=out.name
assert w==P.cwd()and out==w/'artifacts'/tag and tag in ('v12','v13')
loc=out/'admission-batch';old=out/'campaigns'
expected=98 if tag=='v12'else 20
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_bytes())
def atomic(f,obj):
 tmp=f.with_name(f.name+'.part')
 with tmp.open('x')as fp:
  json.dump(obj,fp,indent=1);fp.flush();os.fsync(fp.fileno())
 tmp.replace(f)
def prior_events():
 events=[]
 for f in sorted(old.glob('*/progress.json')):
  n=f.parent.name
  for r in read(f):
   if r['state']!='review' or r.get('ref'):continue
   log=P(r['log'])
   assert log.parent==f.parent and log.read_text().strip().endswith("RuntimeError: all VM slots busy")
   assert 'raise RuntimeError(\'all VM slots busy\')'in log.read_text()
   assert r['rc']==1 and r['end']-r['start']<10
   if tag=='v13':assert n=='compat' and r['args'][1]in ('client_guard','client_pair')
   else:assert r['driver'] and r['series']==n
   events.append(dict(job=n+'/'+str(r['index']).zfill(3),original=r,sha=sha(log)))
 assert len(events)==expected,len(events)
 return events
def key(row):return row['series']+'/'+str(row['index']).zfill(3)
if sys.argv[1]=='inspect':
 vals=prior_events()
 print(tag,len(vals),collections.Counter(e['original']['args'][1]for e in vals).most_common(3));exit()
if sys.argv[1]=='merge':
 initial=read(loc/'before.json');assert initial==prior_events()
 redo=read(loc/'queue.json');assert len(redo)==len(initial)==expected
 changes={}
 for before,fresh in zip(initial,redo):
  n=fresh['series'];j=fresh['index'];p=old/n/'progress.json'
  if p not in changes:
   changes[p]=read(p)
   assert all(t['state']in ('passed','review')for t in changes[p])
  assert changes[p][j]==before['original']and before['job']==key(fresh)
  assert fresh['args']==before['original']['args'] and fresh['ref'] and fresh['state']in ('passed','review')
  assert fresh['start']>before['original']['end']
  m=out/('stability'if fresh['driver']=='guard'else'runs')/fresh['ref']/'manifest.json'
  assert read(m)['id']==fresh['ref'] and read(m)['stopped']
  changes[p][j]=dict(**fresh,admission_log_sha256=before['sha'])
 for p,changeset in changes.items():
  backup=loc/(p.parent.name+'-before.json')
  assert not backup.exists()
  shutil.copy2(p,backup)
  assert sha(backup)==sha(p)
 for p,changeset in changes.items():atomic(p,changeset)
 print('included all previously unstarted jobs once',len(redo));exit()
assert sys.argv[1]=='run'
if tag=='v13':assert os.environ['PG_EXTRA_DRIVER']=='-v13b'
initial=prior_events()
loc.mkdir()
atomic(loc/'before.json',initial)
rows=[]
for v in initial:
 t=v['original'];n=v['job'].split('/')[0]
 (loc/n).mkdir(exist_ok=True)
 rows.append(dict(args=t['args'],series=n,index=t['index'],state='queued',driver=t.get('driver','case'),env=t.get('env',{})))
atomic(loc/'queue.json',rows)
(loc/'limit').write_text(str(int(sys.argv[2]))+'\n')
mutex=threading.Lock()
def report(row,state,**kv):
 with mutex:
  row.update(state=state,**kv);atomic(loc/'queue.json',rows)
  print(time.strftime('%H:%M:%S'),key(row),state,*row['args'][:4],flush=True)
def run_one(row):
 dest=loc/row['series']
 task=row['driver']
 while True:
  if not (dest/'pause').exists() and int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>9*1024**2:break
  time.sleep(6)
 assert shutil.disk_usage(dest).free>16*2**30
 path=dest/(str(row['index']).zfill(3)+'-'+'-'.join(row['args'][:2])+'.log')

 report(row,'running',start=time.time(),log=str(path))
 with path.open('xb')as file:
  p=sp.run(['python3','-B','-u','bin/'+task+'.py',*row['args']],stdout=file,stderr=sp.STDOUT,stdin=sp.DEVNULL,env={**os.environ,**row['env']})
 passed=False;detail='';ref=None
 try:
  f=path.read_text(errors='replace')
  ids=list(dict.fromkeys(re.findall(r'\b(ow2[45]-[a-zA-Z0-9_-]+?-\d{8}T\d{6}Z-[a-f0-9]{6}|i[ms]2[45]-[a-zA-Z0-9_-]+?-\d{8}T\d{6}Z-[a-f0-9]{6})\b',f)))
  ref=ids[-1]
  evidence=out/('stability' if task=='guard' else 'runs')/ref
  m=json.load(open(evidence/'manifest.json'))
  passed=bool(p.returncode==0 and m['ok'] and m['powered_off'] and m['stopped']and m['status']==0 and not m.get('capture_error')and not m.get('export_error'))
  if not passed:detail=m.get('error') or 'lifecycle or export'
  system=evidence/'evidence/system.log'
  if system.exists():
   faults=re.findall(r'^.*(?:segfault at |general protection fault|kernel panic|uncaught exception|BUG:|Assertion failed).*$',system.read_text(errors='replace'),re.M|re.I)
   if faults:passed=False;detail='log inspection: '+str(faults[:2])[:400]
 except Exception as e:detail=str(e)
 report(row,'passed' if passed else 'review',rc=p.returncode,ref=ref,end=time.time(),detail=detail)
 return passed


active=0
def task(r):
 global active
 while True:
  with mutex:
   if active<int((loc/'limit').read_text()):
    active+=1
    break
  time.sleep(2)
 try:return run_one(r)
 finally:
  with mutex:active-=1
with concurrent.futures.ThreadPoolExecutor(10)as pool:
 results=list(pool.map(task,rows))
print(tag,'completed',len(rows),'passed',sum(results))
sys.exit(int(not all(results)))
