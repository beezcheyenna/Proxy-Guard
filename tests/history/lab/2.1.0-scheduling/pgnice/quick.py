if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import collections,csv,glob,json,sys,math,statistics as S
from pathlib import Path as P
def q(x):return sorted(x)[math.ceil(len(x)*.95)-1]
def load(p):return json.loads(p.read_text())
r=collections.defaultdict(list);cpu=collections.defaultdict(list)
for p in sorted(P('net/runs').glob('*/case.json')):
 c=load(p);d=p.parent/'ow24/evidence'
 if c['result']!='executed':
  z=p.parent/'ow24/console.log'
  s=[t for t in z.read_text(errors='ignore').splitlines() if 'LAT22' in t] if z.exists()else[]
  print(c['label'],c['result'],s[-1][:70]if s else c.get('error','')[:88]);continue
 tag=c['script'];n=json.loads((d/'priorities.jsonl').read_text().splitlines()[0])['nice']
 for f in sorted(d.glob('*-measure.json')):
  m=load(f);t=m['kill_ns'];end=max(x['first_missing_tx']for x in m['paths'].values())
  pid=m['pid'];lo=max(y['last_tx']for y in m['paths'].values())
  flow=f.name.split('-')[1];mode=flow if tag!='cross' else 'mode'+(d/f'peer-{pid}.tsv').read_text().splitlines()[1].split()[0]
  r[tag,n,mode].append((round((end-t)/1e6,4),round((lo-t)/1e6,4),c['label'],f.name[:8]))
 if tag=='defaults':
  for y in map(json.loads,(d/'overhead.jsonl').read_text().splitlines()):cpu[n,y['label']].append(y['percent'])
for (tag,n,mode),data in sorted(r.items()):
 m=[x[0]for x in data];print(tag,n,mode,len(m),*(round(v,2)for v in [S.median(m),q(m),max(m)]),sum(x[1]>40 for x in data),sum(x[1]<=40<x[0] for x in data))
 if tag=='defaults':print('max',max(data))
for x,nums in sorted(cpu.items()):print(x,round(S.mean(nums),4))
