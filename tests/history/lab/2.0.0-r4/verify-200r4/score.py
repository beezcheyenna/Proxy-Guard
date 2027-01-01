if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,json,glob,collections
from pathlib import Path
def read(d,f):
 f=d/(f+'.jsonl')
 return [json.loads(l) for l in f.open() if l.strip()] if f.is_file() else []
for arg in sys.argv[1:]:
 for d in sorted(Path(arg).glob('*/evidence')):
  m={row['step']:row['t'] for row in read(d,'milestones')}
  if 'natural:start' not in m:continue
  a=m['natural:start'];b=m['natural:end']
  def get(f):return [z for z in read(d,f) if a<=z['t']<=b]
  def stats(data,k):return dict(collections.Counter(k(z) for z in data))
  print(d.parent.parent.name,round(b-a,1),stats([j for j in get('events') if j['name'].startswith('psw')],lambda x:x['name']), stats(get('ping'),lambda x:(x['target'],x['ok'])),stats(get('status'),lambda x:x['value'].get('enforcement')),stats(get('https'),lambda x:x['status']))
  print('states',stats([z for z in get('file-events') if z['name']=='status.json'],lambda x:(x['value'].get('phase'),x['value'].get('reason'))))
  u=None;windows=[]
  for z in get('path-audit'):
   if not z['match'] and u is None:u=z['t']
   elif z['match'] and u:windows.append((round(z['t']-u,2),round(u,2)));u=None
  print('mismatch',len(windows),'slowest',sorted(windows,reverse=True)[:4],'open',u,'full',stats(get('path-audit'),lambda x:x['decision'].get('updated')))
