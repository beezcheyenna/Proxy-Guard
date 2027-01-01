if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,time
from pathlib import Path as P
a=P('artifacts')
jobs=json.loads((a/'progress.json').read_text())['jobs']
planned=[j['args'] for j in jobs if j.get('script')=='recheck.py']
for p in a.glob('extra-candidate-*.json'):planned.extend(j['args']for j in json.loads(p.read_text()))
new=[]
for k,attempts in json.loads((a/'audit.json').read_text())['grid'].items():
 if not attempts or attempts[0]['ok']:continue
 f,combo,mode=k.split('.')
 args=[f,'case','client_guard',combo,mode]
 if args not in planned and [f,'case','client_pair',combo]not in planned:new.append(dict(script='recheck.py',args=args,priority=False))
if new:
 f=a/('extra-candidate-'+str(time.time_ns())+'.json');t=f.with_suffix('.new');t.write_text(json.dumps(new,indent=1));t.replace(f);print('additional confirmation',len(new))
