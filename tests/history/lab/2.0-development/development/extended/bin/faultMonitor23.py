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


import datetime
tot=collections.Counter()
hits=[]
pattern=re.compile(r'\b(?:segfault at |general protection fault|kernel panic|uncaught exception|BUG:|Assertion failed|out of memory: killed process|invoked oom-killer|kernel oops|unable to handle kernel|hard LOCKUP|soft lockup|call trace:|killed process \d+ \(|watchdog: BUG:)',re.I)
stages=re.compile(r'^(\d{8}T\d{6}Z) (\S+)$',re.M)
def phase(ts,path):
 pts=[]
 if not path or not path.is_file():return ''
 for a,b in stages.findall(path.read_text(errors='replace')):
  t=datetime.datetime.strptime(a,'%Y%m%dT%H%M%SZ').replace(tzinfo=datetime.timezone.utc).timestamp()
  pts.append((t,b))
 return next((b for t,b in reversed(pts)if t<=ts),'unknown')
for label,base in [('runtime',w.parent/'other17'),('release',w.parent/'clean17')]:
 root=base/'artifacts/v14';indexed={}
 for f in sorted((root/'campaigns').glob('*/progress.json')):
  for r in read(f):
   if r.get('ref'):indexed[r['ref']]=(f.parent.name+'/'+str(r['index']).zfill(3),P(r['log']),r['state'])
 for kind in ('runs','stability'):
  for d in sorted((root/kind).iterdir() if (root/kind).exists()else []):
   fp=d/'evidence/system.log'
   if not fp.is_file()or not(d/'manifest.json').is_file():continue
   m=read(d/'manifest.json')
   if not(m.get('stopped') and m.get('powered_off')):continue
   job,b,s=indexed.get(d.name,('other',None,'n/a'))
   tot[label]+=1
   for l in fp.read_text(errors='replace').splitlines():
    t=pattern.search(l)
    if not t:continue
    typ=t.group(0)
    prog=re.search(r'\b([a-zA-Z0-9_-]+)\[\d+\]: segfault',l)
    try:ts=datetime.datetime.strptime(' '.join(l.split()[:5]),'%a %b %d %H:%M:%S %Y').replace(tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:ts=0
    hits.append(dict(build=label,firmware=m.get('fw'),job=job,run=d.name,controller=s,guest_log_time_utc=ts,nearest_step=phase(ts,b),fault=typ,program=prog[1]if prog else '',evidence_sha256=sha(fp)))
print(dict(tot),'flagged',len(hits))
for i in hits[:20]:print(i['build'],i['firmware'],i['job'],i['controller'],i['run'][:27],i['nearest_step'],i['fault'],i['program'])
if hits:table('system-faults',hits)
save('system-observations',dict(logs=dict(tot),alerts=len(hits),faults_by_program=dict(collections.Counter(i['program']for i in hits)),machine_runs_with_alerts=len(set(i['run']for i in hits))))
