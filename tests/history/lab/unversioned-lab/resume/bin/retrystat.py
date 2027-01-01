if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,collections as C
for d in sorted(P(os.environ['S']).glob('*T143210Z-*/evidence')):
 if not (d/'off.jsonl').exists():continue
 print(d.parent.name, 'vless' if 'vless' in (d/'client-start.log').read_text()else 'socks')
 packets=C.defaultdict(list)
 for name in ['router','peer']:
  for l in (d/(name+'.jsonl')).open():
   k,t,iface,ty,sp,dp=json.loads(l)
   packets[k].append((t,iface+str(ty),sp,dp))
 for group in ['off','ena']:
  if not (d/(group+'.jsonl')).exists():continue
  rows=[json.loads(l)for l in(d/(group+'.jsonl')).open()]
  fails=[r for r in rows if not r[1]]
  def signs(k):return tuple(s for t,s,*_ in sorted(packets[k]))
  print(group,len(rows),'retry ok',sum(r[3]>=1 and r[1] for r in rows),'lost',len(fails),C.Counter(r[0][3:5] for r in fails))
  if group=='off':
   print('ok',C.Counter(signs(r[0]) for r in rows if r[1]).most_common(1))
   if fails: print('lost',C.Counter(signs(r[0]) for r in fails).most_common(2),packets[fails[0][0]][:5])
   print('udp',[(n,[s for s in (d/('off-'+n+'.log')).read_text().splitlines()if s.startswith('Udp:')][-1:]) for n in ['peer','router']])
  if group=='ena':
   for when in ('before','after'):
    p=d/('ena-'+when+'-live.json')
    if p.exists():
     v=json.loads(p.read_text());print(v.get('enforcement'),[r['packets']for r in v['permit']['counters']['decision']])

