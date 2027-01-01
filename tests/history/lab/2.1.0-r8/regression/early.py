if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,statistics as s,math,collections as c
from pathlib import Path as P
def rd(t):return list(csv.DictReader(P('report/'+t+'.tsv').open(),delimiter='\t'))
rows=[a for a in rd('capture-all') if a['status']=='executed' and a['group']=='comparison']
for v in ('2.1.0-r7','2.1.0-r8'):
 for cl in ('p2s','pwxr','all'):
  r=[a for a in rows if a['version']==v and (cl=='all' or a['client']==cl)]
  if r:
   hi=sorted(float(x['cutoff'])for x in r)
   print(v,cl,len(r),s.median(hi),hi[math.ceil(.95*len(hi))-1],hi[-1],c.Counter(x['category']for x in r))
