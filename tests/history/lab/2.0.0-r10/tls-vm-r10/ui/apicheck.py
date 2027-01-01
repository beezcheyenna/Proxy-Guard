if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,csv,collections,time
from pathlib import Path
def rows(path):
 return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
item,=[r for r in json.loads(Path('ui/summary.json').read_text()) if r['scenario']=='ui-api' and r['complete']]
base=Path('runs',item['directory'])
D=base/item['fw']/'evidence'
states=rows(D/'api-effective.jsonl')
sent=rows(D/'sent.jsonl')
keep=rows(D/'keep.jsonl')
changes=[]
for row in states:
 e=row.get('enforcement')
 if not changes or changes[-1]['enforcement']!=e:changes.append(dict(enforcement=e,from_time=row['start'],to_time=row['t'],n=1))
 else:
  changes[-1]['to_time']=row['t'];changes[-1]['n']+=1
with Path('ui/API回显.tsv').open('w') as f:
 w=csv.writer(f,delimiter='\t');w.writerow(['开始秒','结束秒','状态','序号','IPv4 TCP','IPv4 UDP','IPv6 TCP','IPv6 UDP'])
 for batch in sent:
  start,end=batch['start'],batch['t']
  assert [(i['version'],i['proto']) for i in batch['probes']]==[('4','tcp'),('4','udp'),('6','tcp'),('6','udp')]
  row=[bool(i.get('echo')) for i in batch['probes']]
  cover=[c for c in changes if c['from_time']<=start and end<=c['to_time'] and c['enforcement']]
  if cover:
   c,=cover
   c['groups']=c.get('groups',0)+1
   c['echoes']=[x+int(y) for x,y in zip(c.get('echoes',[0]*4),row)]
   mode=c['enforcement']
  else: mode='transition'
  w.writerow([f'{start:.3f}',f'{end:.3f}',mode,batch['n'],*map(int,row)])
ev=rows(base/'browser/evidence/ui.jsonl')
safe={m['id']:m['value'] for m in ev if m['id'].endswith(('.http','.ok','.enforced')) or m['id'] in ('api.retry.fixed-end','api.default.duration','api.configured','api.change')}
res=dict(retries=[m for m in ev if m["id"].startswith("api.retry.") and isinstance(m.get("value"),dict) and m["value"].get("http")==503],changes=changes,states=len(states),invalid=sum('failed'in x for x in states),groups=len(sent),overlap=len(sent)-sum(x.get('groups',0) for x in changes),existing_samples=len(keep),requests=safe)
Path('ui/api-summary.json').write_text(json.dumps(res,indent=2,ensure_ascii=False)+'\n')
print(changes)
print({k:safe[k] for k in safe if not k.endswith(('.http','.ok')) or (safe[k]!=200 and safe[k] is not True)})
