if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,os,collections as C
from pathlib import Path as P
def lines(f):return list(map(json.loads,f.open()))
for d in sorted(P(os.environ['S']).glob('ow*-shifted-*/evidence')):
 if not(d/'ena.jsonl').exists():continue
 rows=lines(d/'ena.jsonl')
 bad={r[0]for r in rows if not r[1]};later={r[0] for r in rows if r[1] and r[3]>=1}
 packets=C.defaultdict(list);assigned=C.defaultdict(set);origin={}
 for k,t,dev,typ,sp,dp in lines(d/'peer.jsonl'):
  if dev=='pgwan1'and typ==0:
   if k not in origin:origin[k]=dp
   assigned[dp].add(k)
  packets[k].append([t,dev,typ,sp,dp])
 def coll(keys):
  return sum(k in origin and any(z!=k for z in assigned[origin[k]]) for k in keys)
 print(d.parent.name,len(rows),'failed',len(bad),'retries OK',len(later),'overlap',coll(later),'lost at backend',sum(k in origin and not any(r[1]=='lo'for r in packets[k])for k in bad),'collision',coll(bad))
 v=json.loads((d/'ena-after-live.json').read_text())
 print('drops',[(a['reason'],a['packets'])for items in v['permit']['counters'].values()for a in items if a['packets']])
 if not(d/'fast-samples.jsonl').exists():continue
 ss=lines(d/'fast-samples.jsonl')
 prev=ss[0];print('samples',len(ss))
 for x in ss[1:]:
  if x['trip']!=prev['trip'] or x['identities']!=prev['identities'] or x['all_up']!=prev['all_up']:
   print('change',x['updated_uptime'],x['cause'],x['phase'],[x[i]for i in ['trip','all_up','tcp','udp','dns','stale','remote_up','log_pending']])
   for key in ('tcp','udp','dns'):
    if prev['identities'].get(key)!=x['identities'].get(key):
     a=C.Counter(prev['identities'][key].split(','));b=C.Counter(x['identities'][key].split(','));print('ids',key,'new',list((b-a).items())[:4],'old',list((a-b).items())[:4])
  prev=x

