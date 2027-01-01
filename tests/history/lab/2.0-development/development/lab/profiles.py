if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import sys,json,collections,statistics
p=Path(sys.argv[1])
data=[json.loads(s)for s in open(p/'ticks.jsonl')]
stats=[json.loads(s)for s in open(p/'metrics.jsonl')]
for sample in stats:
 for role in ['heartbeat','tick']:
  rows=[r for r in data if r['role']==role and sample["start"]<=r["t"]<=sample["end"]]
  if not rows:continue
  print(sample['tag'],role,len(rows), 'times',[round(r['t']-sample['start'],2) for r in rows], 'costs',[round(r['ms'])for r in rows])
  sums=collections.defaultdict(lambda:[0,0,0])
  for x in rows:
   for k,v in x['trace'].items():
    for i,value in enumerate(v):sums[k][i]+=value
  print(' '.join(f'{k}[{v[0]}] {v[1]/len(rows):.1f}/{v[2]/len(rows):.1f}' for k,v in sorted(sums.items(),key=lambda w:-w[1][1]) if max(v[1:])>6))
 x=json.load(open(p/'last-state.json'))
 print({k:x.get(k)for k in ['updated_uptime','applied_expires','blocked','phase','heartbeat_probe_seen','next_probe']},[k for k in x['fast_config']['client_profile'] if k in ['socks_auth_file','revision','observed_uptime','native_core']])
