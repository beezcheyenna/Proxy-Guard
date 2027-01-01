if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,os,datetime as D,collections as C
from pathlib import Path as P
now=D.datetime.now(D.timezone.utc)
items=[]
for q in ['raw','qbench','net','continuous']:
 for f in (P(os.environ['W'])/q).rglob('case.json'):
  try:g=json.loads(f.read_text())
  except:continue
  items.append((f,g,q))
a=[(f,g)for f,g,q in items if g['result']=='in-progress']
bad=[(f.parent.name[-8:],g.get('label',g.get('script')),g.get('error','')[-85:])for f,g,q in items if g['result']=='incomplete']
jobs=[l.split()for l in P('logs/jobs.log').read_text().splitlines() if ' end 'in l]
print(now.strftime('%H:%M:%S'),'jobs',len(jobs),'/74',[(l[2],l[3])for l in jobs if l[3]!='0'],'cases',C.Counter(q for f,g,q in items if g['result']=='executed'),'incomplete',bad[-4:])
print('active:',*(str(g.get('label',g['script']+'-'+g['client']))+'('+str(round(now.timestamp()-g['started']))+')' for f,g in a))
print('VM events',C.Counter(json.loads(l)['event'] for p in [P('vm/logs/vm.jsonl'),P('ui/vm/logs/vm.jsonl')]if p.exists() for l in p.read_text().splitlines()if l.strip()),'errors',[p.name for q in ['logs','net/logs']for p in P(q).glob('*.rc')if p.read_text().strip()!='0'])
