if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from assess import *
import sys
for name in sys.argv[1:]:
 d=next(Path(name).glob('*/evidence'),None)
 if d is None:continue
 m={e['step']:e['t']for e in lines(d,'milestones')}
 if 'natural:start' not in m:continue
 a=m['natural:start'];b=m['natural:end']
 p=[x['start']for x in lines(d,'ping') if not x.get('ok') and x['target']=='wan4' and a<x['t']<b]
 print(name,len(p),[round(x,1) for x in p][:26])
 if not p:continue
 k=p[0]; items=[]
 for x in list(lines(d,'path-audit'))+list(lines(d,'file-events')):
  t=x['t']
  if t<k-7 or t>k+6:continue
  if 'set' in x:
   z=x['decision']
   items.append((round(t,2),'  ',x['set'][:1]+x['set'][-4:],int(x['match']),int(x['requested']),int(x['busy']),z.get('updated'),str(z.get('change'))[-4:],z.get('error')))
  elif x.get('name')=='status.json':
   z=x['value'];items.append((round(t,2),z.get('phase'),z.get('probe_waiting'),z.get('reason'),z.get('passwall_elements_since')))
 for row in sorted(items):print(*row)
