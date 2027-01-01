if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,os
from collections import Counter
items=[];events=[]
for q in ['raw','qbench','net','continuous']:
 for f in sorted((P(os.environ['W'])/q).rglob('case.json')):
  if f.parent.parent.name!='runs':continue
  c=json.loads(f.read_text());assert c['result']!='in-progress'
  for name,g in c.items():
   if type(g)!=dict or 'command' not in g:continue
   a=g['command'];assert a[0]=='qemu-system-x86_64' and a[a.index('-nic')+1]=='none' and '-nodefaults'in a
   assert g['exit']==0 and g['boot'] and all(not P(x).stat().st_mode&0o222 for x in g['base_chain'])
   assert all(a[i+1].startswith('stream,') and 'addr.type=unix' in a[i+1]for i,x in enumerate(a) if x=='-netdev')
   items.append(dict(id=f.parent.name[-8:],test=q,role=name,script=c['script'],variant=c['variant'],fw=c['fw'],client=c['client'],scenario=c['scenario'],result=c['result'],pid=g['pid'],start=g['started'],end=g['stopped'],isolation='unix',exit=g['exit'],record=str(f.relative_to(P(os.environ['W'])))))
for p in ('vm/logs/vm.jsonl','ui/vm/logs/vm.jsonl'):
 events+=list(map(json.loads,P(p).read_text().splitlines()))
assert max(x['count']for x in events)<=8 and not any(x['event']in['excess-abort','external-excess']for x in events)
assert Counter(i['pid']for i in items)==Counter(e['pid']for e in events if e['event']=='boot')==Counter(e['pid']for e in events if e['event']=='exited')
print('total guest boots and exits:',len(items),Counter((x['test'],x['result'])for x in items),'peak',max(e['count']for e in events))
with P('report/all-vms.tsv').open('w')as f:
 w=csv.DictWriter(f,fieldnames=list(items[0]),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(items)
