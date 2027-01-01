if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,subprocess as sp,time,shutil,threading,concurrent.futures,re
from pathlib import Path as P
from case import names,HB_CASES
w=P(os.environ['W']);out=P(os.environ['out']);tag=os.environ["tag"]
assert w==P.cwd() and w in out.parents and out.name==tag
kind,num,series,*extra=sys.argv[1:];num=int(num)
assert 1<=num<=11 and re.fullmatch('[0-9A-Za-z_-]+',series)
fws=['ow24','im25','is24','ow25','im24','is25']
cases=['pwx','nkr','hpt','p2s','ocr','pwsr','p2x','nkt','hpr','pws','oct','pwxr']
assert set(cases)==set(names)
if kind=='matrix':
 jobs=[]
 for i,c in enumerate(cases):
  for j in range(6):
   fw=fws[(j+i)%6]
   if c not in ('ocr','oct'):jobs.append([fw,'client_pair',c])
   else:
    for mode in ('public','web'):jobs.append([fw,'client_guard',c,mode])
 assert len(jobs)==84
 jobs.sort(key=lambda a:0 if a[2]=='hpt' and a[0]in('is25','im24')else 1)
elif kind=='lifecycle':
 jobs=[[fw,k] for k in ('standard_install','upgrade','upgrade102','package_replacement','active_uninstall')for fw in fws]
elif kind=='heart':
 jobs=[[fw,k] for k in HB_CASES+['heartbeat_api']for fw in ['ow24','ow25'] if k!='hb_bridge_filter' or fw=='ow24']
elif kind=='wake':
 jobs=[]
 for label,seconds in [('hook','.08'),('managed','.08'),('managed','4'),('managed','.02'),('pm','.08'),('pmcancel','.08'),('cancel','.08'),('reject','.08'),('error','.08')]:
  for fw in ('ow24','ow25'):
   suffix=(('-'+seconds.replace('.','s')) if label=='managed' and seconds!='.08' else '')
   jobs.append([fw,'safe-'+label+suffix,'client=pwx','driver=h04guard','label='+label,'activate=0','altkernel=ubuntu','sleep='+seconds,'limit=450'])
 (out/'stability').mkdir(exist_ok=True)
elif kind=='custom':jobs=[s.split() for s in extra]
else:raise ValueError(kind)
dest=out/'campaigns'/series;dest.mkdir(parents=True,exist_ok=False)
rows=[dict(args=j,index=i,state='queued')for i,j in enumerate(jobs)]
mutex=threading.Lock()
def report(row,state,**kv):
 with mutex:
  row.update(state=state,**kv)
  tmp=dest/'progress.tmp';tmp.write_text(json.dumps(rows,indent=1));tmp.replace(dest/'progress.json')
  print(time.strftime('%H:%M:%S'),row['index'],state,' '.join(row['args'][:4]),flush=True)
def run_one(row):
 while True:
  if (P(os.environ['v'])/'prepared'/(row['args'][0]+'-probe.json')).is_file() and not (dest/'pause').exists() and int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>9*1024**2:break
  time.sleep(6)
 assert shutil.disk_usage(dest).free>16*2**30
 path=dest/(str(row['index']).zfill(3)+'-'+'-'.join(row['args'][:2])+'.log')
 task='extendedState14'
 report(row,'running',start=time.time(),log=str(path))
 with path.open('xb')as file:
  pool={'ow24':'16-19','is25':'16-19','ow25':'36-39','is24':'36-39','im24':'32-35','im25':'32-35'}[row['args'][0]]
  node=0 if pool=='16-19'else 1
  p=sp.run(['/usr/bin/numactl','--physcpubind='+pool,'--preferred='+str(node),'python3','-B','-u','bin/'+task+'.py',*row['args']],stdout=file,stderr=sp.STDOUT,stdin=sp.DEVNULL)
 passed=False;detail='';ref=None
 try:
  f=path.read_text(errors='replace')
  ids=list(dict.fromkeys(re.findall(r'\b(ow2[45]-[a-z0-9_-]+?-\d{8}T\d{6}Z-[a-f0-9]{6}|i[ms]2[45]-[a-z0-9_-]+?-\d{8}T\d{6}Z-[a-f0-9]{6})\b',f)))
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
sema=threading.Lock()
used=0
def one(row):
 global used
 while True:
  with sema:
   f=dest/'limit'
   limit=int(f.read_text().strip()) if f.exists()else int(os.environ.get('INITIAL_LIMIT',num))
   if used<limit:
    used+=1;break
  time.sleep(3)
 try:return run_one(row)
 finally:
  with sema:used-=1
with concurrent.futures.ThreadPoolExecutor(num)as pool:
 ret=list(pool.map(one,rows))
print('passed',sum(ret),'of',len(rows),flush=True)
sys.exit(int(not all(ret)))
