if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,collections
from pathlib import Path as P
root=P('evidence')
sources=[('ui',P('r10/vm/logs/vm.jsonl')),('upgrade',root/'guard/vm.jsonl'),('focus',root/'focus/logs/vm.jsonl'),('repeat',root/'repeat/logs/vm.jsonl'),('tiny',root/'tiny/logs/vm.jsonl'),('extra',root/'additional/logs/vm.jsonl'),('net',root/'vm/vm.jsonl')]
total=set()
stats=[]
for name,p in sources:
 arr=[json.loads(r)for r in p.read_text().splitlines()]
 booted={q['pid']:q for q in arr if q['event']=='boot'};exited={q['pid']:q for q in arr if q['event']=='exited'}
 print(name,len(booted),len(exited),'peak',max(q['count'] for q in arr))
 assert booted.keys()==exited.keys() and not total.intersection(booted) and all(a['rc']==0 for a in exited.values())
 assert not any(q['event']=='excess-abort' or q['count']>8 for q in arr)
 total.update(booted)
 for key,b in booted.items():
  x=exited[key];stats.append([name,b['run'],b['name'],key,b['time'],x['time'],b['count'],x['count'],x['rc']])
P('checks/vms.tsv').write_text('category\tcase\tguest\tpid\tstart\tend\tcountAtStart\tcountAtExit\trc\n'+''.join('\t'.join(map(str,r))+'\n'for r in sorted(stats,key=lambda a:a[4])))
print(len(total),'exits verified, final count',max(stats,key=lambda q:q[5])[-2])
