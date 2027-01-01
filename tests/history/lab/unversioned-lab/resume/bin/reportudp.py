if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,os,collections as C
for d in sorted(P(os.environ['S']).glob('*/evidence')):
 if not (d/'off.jsonl').exists():continue
 print(d.parent.name)
 packets=C.defaultdict(list)
 for name in ['router','peer']:
  for l in (d/(name+'.jsonl')).open():
   k,t,iface,ty,sp,dp=json.loads(l)
   packets[k].append((t,iface+str(ty)+('q' if dp in [18080,23456]else'r')))
 for group in ['off','ena']:
  if not (d/(group+'.jsonl')).exists():continue
  rows=[json.loads(l)for l in(d/(group+'.jsonl')).open()]
  fails=[r for r in rows if not r[1]]
  def signs(k):return tuple(s for t,s in sorted(packets[k]))
  print(group,len(rows),'lost',len(fails),C.Counter(r[0][3:5] for r in fails),'reused ports',sum(r[5]!=None for r in fails))
  print('ok',C.Counter(signs(r[0]) for r in rows if r[1]).most_common(1))
  print('lost',C.Counter(signs(r[0]) for r in fails).most_common(5))
  if fails:print(fails[0],fails[-1])
  if group=='ena':
   for when in ('before','after'):
    p=d/('ena-'+when+'-live.json')
    if p.exists():
     v=json.loads(p.read_text());print(v.get('enforcement'),v.get('permit',{}).get('counters'))

