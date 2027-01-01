if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,collections
for f in sorted(P('checks/interim').glob('*/*/flat.jsonl')):
 a=[json.loads(l)for l in f.read_text().splitlines()]
 print(f.parent,len(a),'shadows',set(tuple(q) for d in a for q in d['raised']))
 if not any(k[5] or k[4] and abs(k[4])>1 for d in a for k in d['opts']): print('All option centers, hints aligned')
 else:print('options',collections.Counter((k[0],k[1],k[2],k[3],k[4],k[5])for d in a for k in d['opts']).most_common(10))
 if any(k[5] or k[4] and abs(k[4])>1 for d in a for k in d['opts']): print('off center',[(d['id'],k[7],k[5]) for d in a for k in d['opts'] if k[5] or k[4] and abs(k[4])>1][:10])
 print('buttons',collections.Counter((b[0],b[2],b[3],b[4],b[5],b[6],b[7]) for d in a for b in d['buttons'] if abs(b[2])>1 or b[3:6]!=['none']*3 or b[6]>1 or b[7]>1).most_common(8))
for f in sorted(P('checks/interim').glob('*/*/effects.jsonl')):
 a=[json.loads(l) for l in f.read_text().splitlines()]
 print(f.parent,dict((k,v) for d in a for k,v in d['out'].items()))
 print('flags',collections.Counter(tuple(k)for d in a for k in d['align']if abs(k[1])>1).most_common(16))
