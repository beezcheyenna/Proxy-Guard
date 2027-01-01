if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')

import subprocess as sp, time, datetime
mode=sys.argv[1]
assert mode in ('absent','disabled')
cpu=sorted(os.sched_getaffinity(0))
assert cpu==[12,13]
root=o/'timing-twin'/mode
root.mkdir(parents=True)
assert w.name=='verified17'
t0=time.monotonic()
log_file=(root/'vm.log').open('xb')
p=sp.Popen([sys.executable,'-Bu','bin/witness26.py','is24',mode,'605'],stdout=log_file,stderr=sp.STDOUT)
with (root/'ticks.jsonl').open('x')as out:
 while p.poll()is None:
  a=time.monotonic();utc=time.time();u=time.process_time();known=0
  for i in range(30000):known+=i
  assert known==449985000
  fin=time.monotonic()
  cpu_used=time.process_time()-u
  scheduler=list(map(int,P('/proc/self/schedstat').read_text().split()))
  print(json.dumps([round(utc,6),round(a,6),round(fin-a,6),round(cpu_used,6),*scheduler],separators=(',',':')),file=out)
  time.sleep(max(0,.1-(time.monotonic()-a)))
log_file.close()
assert p.returncode==0,log(root,'vm')[-200:]
vmId=log(root,'vm').strip().splitlines()[-1].split()[0]
m=read(o/'timing-control'/vmId/'manifest.json')
assert m['ok'] and m['control']==mode and m['host_cpus']==cpu
record=dict(cpu=cpu,vm=vmId,mode=mode,hostTicksSha256=sha(root/'ticks.jsonl'),vmManifestSha256=sha(o/'timing-control'/vmId/'manifest.json'),controller=sha(P(__file__)))
(root/'index.json').write_text(json.dumps(record,indent=1)+'\n')
print(vmId,'guest and parent clocks measured in',round(time.monotonic()-t0,3),'s')
