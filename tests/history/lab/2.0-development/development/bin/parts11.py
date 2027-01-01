if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,hashlib,csv,os,statistics as st
from pathlib import Path as P
o=P(os.environ['out']);w=P(os.environ['W']);dest=o/'results';assert w==P.cwd()and w in o.parents
def rows(k):return list(csv.DictReader((dest/(k+'.csv')).open(encoding='utf-8-sig')))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
items=[]
for prefix,bucket in [('', 'bench'), ('quiet-', 'quiet')]:
 for record in rows(prefix+'cpu-runs'):
  ev=o/record.get('batch','perf-data')/record['profile']/bucket/record['run']/'evidence'
  assert sha(ev/'metrics.jsonl')==record['raw_sha256']
  for line in (ev/'metrics.jsonl').read_text().splitlines():
   r=json.loads(line);base=dict(group='parallel' if not prefix else 'settled',profile=record['profile'],firmware=record['firmware'],vCPU=int(record['vCPU']),state=r['tag'][:-1],window=int(r['tag'][-1])+1,seconds=round(r['seconds'],3),one_logical_CPU_pct=r['pg'],healthy_samples=r['ok'],sample_count=r['samples'],held_samples=r['held'])
   assert all(len(v)==2 for v in r['p'].values())
   for key in ('setup','daemon','fast_watch','heartbeat_watch','supervisor'):
    base[key+'_pct']=round(sum(r['p'].get(key,[0,0])),5)
   assert abs(sum(base[k+'_pct']for k in ('setup','daemon','fast_watch','heartbeat_watch','supervisor'))-r['pg'])<.001
   base['run']=record['run']
   items.append(base)
assert len(items)==240
with (dest/'cpu-by-process.csv').open('w',encoding='utf-8-sig',newline='')as f:
 doc=csv.DictWriter(f,list(items[0]));doc.writeheader();doc.writerows(items)
for state in ('disabled','web','public'):
 for i in [1,2]:
  r=[a for a in items if a['group']=='settled' and a['profile']==o.name and a['state']==state and a['window']==i]
  print(state,i,'all',round(st.mean(a['one_logical_CPU_pct']for a in r),4),'supervisor',round(st.mean(a['supervisor_pct']for a in r),4))
