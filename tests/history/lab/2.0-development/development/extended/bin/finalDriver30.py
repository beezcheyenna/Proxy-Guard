if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,re,shutil,subprocess as sp,time,hashlib,threading,concurrent.futures
from pathlib import Path as P
w=P(os.environ['W']);out=P(os.environ['out'])
assert w==P.cwd() and out==w/'artifacts/v14'
assert hashlib.sha256((out/'gnu17-set/SHA256SUMS').read_bytes()).hexdigest()=='a0393ae0dfe907e3c959e04d2908de85ad4f0d40edc4dd4a3fda54f55d36692c'
name,slots,*ids=sys.argv[1:]
assert re.fullmatch('[a-zA-Z0-9]+',name) and 1<=int(slots)<=8 and ids
rows=[];main={p.parent.name for p in (w/'artifacts/v10/campaigns').glob('*/progress.json')}-{'extended','longPair','endurance'}
for x in ids:
 grp,i=x.split('/')
 assert re.fullmatch('[a-zA-Z0-9_]+',grp) and i.isdecimal()and grp in main
 p=w.parent/'verified17/artifacts/v14/campaigns'/grp/'progress.json';a=json.loads(p.read_bytes())[int(i)]
 assert a['index']==int(i) and a['state']in ('review','passed')
 if grp=='compat':assert name.startswith('client')
 args=a['args']
 e=a.get('env',{})
 assert all(re.fullmatch('[A-Z0-9_]+',k) and type(v)==str for k,v in e.items())
 drv=a['driver']if grp!='compat'else 'case'
 assert re.fullmatch('[a-zA-Z0-9_]+',drv)
 rows.append(dict(args=args,env=e,driver=drv,source_job=grp+'/'+i.zfill(3),source_state=a['state'],series=name,index=len(rows),state='queued'))
dst=out/'campaigns'/name;dst.mkdir()
groups={name:rows}
(dst/'progress.json').write_text(json.dumps(rows,indent=1))
mutex=threading.Lock()
def report(row,state,**kv):
 with mutex:
  row.update(state=state,**kv);k=row['series'];d=out/'campaigns'/k
  f=d/'progress.tmp';f.write_text(json.dumps(groups[k],indent=1));f.replace(d/'progress.json')
  print(time.strftime('%H:%M:%S'),k,row['index'],state,' '.join(row['args'][:4]),flush=True)
def run_one(row):
 dest=out/'campaigns'/row['series']
 task=row['driver']
 while True:
  if not (dest/'pause').exists() and int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>9*1024**2:break
  time.sleep(6)
 assert shutil.disk_usage(dest).free>16*2**30
 for _ in range(160):
  if (w/'vm/v14/prepared'/(row['args'][0]+'-probe.json')).is_file():break
  time.sleep(2)
 else:raise RuntimeError(row['args'][0]+' package setup incomplete')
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


with concurrent.futures.ThreadPoolExecutor(int(slots))as pool:
 ret=list(pool.map(run_one,rows))
print('passed',sum(ret),'of',len(ret))
sys.exit(int(not all(ret)))
