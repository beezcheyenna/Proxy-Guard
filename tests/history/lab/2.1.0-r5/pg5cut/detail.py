if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys, json,csv
from pathlib import Path as P
for key in sys.argv[1:]:
 id,trial=key.split('/')
 d=next(P('vm/runs').glob('*'+id+'/*/evidence'))
 m=json.loads((d/(trial+'-measure.json')).read_text()); t=m['kill_ns']
 print(key,m['pid'],[(k,round((v-t)/1e6,4))for k,v in m.items() if k.endswith('_ns') and k!='maxgap_ns' and v])
 data=list(csv.DictReader((d/('obs-%d.tsv'%m['pid'])).open(),delimiter='\t'))
 last=None
 for r in data:
  curr=(r['state'],int(r['flags'])&4,r['processor'],r['wchan'])
  at=(int(r['start'])-t)/1e6
  if at< -1:continue
  if curr!=last or abs(at-round(at/10)*10)<0.29:
   print(round(at,3),*curr,round(int(r['cpu'])/1e6,3),round(int(r['wait'])/1e6,3))
  last=curr
 p=d/(trial+'-timeline.tsv')
 if p.exists():
  lines=p.read_text().splitlines()
  print(lines[0])
  lead=lines[0].split()[2]; last=None
  for r in csv.DictReader(lines[1:],delimiter=' '):
   at=(int(r['start'])-t)/1e6
   if r['tid']==lead or at< -10 or at>80:continue
   curr=r['tid'],r['state'],r['call'],r['wchan'],round(int(r['wait'])/1e6,2)
   if curr!=last:print('worker',round(at,2),round((int(r['end'])-t)/1e6,2),*curr)
   last=curr
 for r in map(json.loads,(d/'after.jsonl').read_text().splitlines()):
  if r.get('trial',r['kind'])==trial:print('source',r['lease'].get('source'),r['last']['uptime_ms']-t/1e6)
