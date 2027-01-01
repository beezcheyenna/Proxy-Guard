if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,sys,statistics
from pathlib import Path as P
from collections import defaultdict
a=defaultdict(list)
for case in sorted(P('vm/runs').glob("*/case.json")):
 info=json.loads(case.read_text());d=case.parent/info['fw']/'evidence'
 for f in sorted(d.glob('*-measure.json')):
  if not f.stat().st_size: continue
  z=json.loads(f.read_text());t=z['kill_ns']
  vals=[round((x-t)/1e6,3) if x else None for x in [z.get('mark_ns'),z['last_live_ns'],z['exit_ns'],z['flush_ns'],max(v['last_tx']for v in z['paths'].values()),max(v['first_missing_tx']for v in z['paths'].values())]]
  key=info['script']+'-'+f.stem.split('-')[-2]
  a[key].append(vals)
  if vals[-1]>30 or 'each' in sys.argv: print(case.parent.name[-8:],key,f.name[:-13],vals, z.get('observer'))
for k,v in sorted(a.items()):
 times=[z[-1] for z in v];gaps=[round(z[-1]-z[-2],3)for z in v]; print('STATS',k,len(times),'p50 max',round(statistics.median(times),3),max(times),'gap',round(statistics.median(gaps),3),max(gaps))

