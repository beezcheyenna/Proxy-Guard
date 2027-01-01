if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,json,collections as C
from pathlib import Path as P
for d in sorted(P(os.environ['S']).glob('ow*-shifted-*/evidence')):
 if not (d/'fast-samples.jsonl').exists():continue
 rows=[json.loads(l)for l in (d/'fast-samples.jsonl').open()]
 fds=[json.loads(l)for l in (d/'fds.jsonl').open()]
 hits=[x for x in rows if x['holding']]
 print(d.parent.name,'fd max',[(k,max(v[2]for v in fds if k==v[1]))for k in set(v[1]for v in fds)],len(rows),'holding',len(hits))
 first=rows[0];prev=first
 for r in rows[1:]:
  if r['trip']!=prev['trip']or r['identities']!=prev['identities']:
   for key in ('tcp','udp','dns'):
    a,b=prev['identities'][key].split(','),r['identities'][key].split(',')
    if a!=b:print(r['updated_uptime'],r['phase'],r['trip'],key,len(a),len(b),'same set',set(a)==set(b),'diff',list(set(a)^set(b))[:4],'dup',[(k,v)for k,v in C.Counter(b).items()if v>1])
  prev=r
