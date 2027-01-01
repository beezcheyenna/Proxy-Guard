if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
plan=P('plans/56-timing.queue');backup=P('inventory/56-timing.before-five.txt')
s=plan.read_text();d={x.split()[0]:x.split()for x in s.splitlines()if x}
old=[k for k in d if (P('logs/jobs')/(k+'.log')).exists()]
assert not backup.exists()
for k in d:
 if k not in old:
  assert d[k][1]=='3';d[k][1]='5'
body='\n'.join(' '.join(row)for row in d.values())+'\n'
assert [a.split()[:1]+a.split()[2:]for a in s.splitlines()]==[a.split()[:1]+a.split()[2:]for a in body.splitlines()]
backup.write_text(s)
tmp=P('plans/56-timing.updated');tmp.write_text(body);os.replace(tmp,plan)
print('ran or active',old,'new five-slot',len(d)-len(old))
