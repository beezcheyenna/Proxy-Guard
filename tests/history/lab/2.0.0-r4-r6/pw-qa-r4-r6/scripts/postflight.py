if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,hashlib,time
from pathlib import Path as P
from collections import Counter
sig=json.loads(P('inventory/bases.json').read_text())
assert len(sig)==130
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
started=time.time()
result={};types=Counter()
for key,(kind,h,size,compared)in sig.items():
 p=P(key)
 assert p.is_absolute() and p.is_file()and p.stat().st_size==size
 got=sha(p)
 assert got==h,p
 types[kind]+=1
 result[key]=got
v=dict(matching=len(result),started=started,finished=time.time(),kinds=types,earlier_reference=sum(v[3]for v in sig.values()),observed=result)
P('report/base-readback.json').write_text(json.dumps(v,indent=1)+'\n')
print('base images and dependencies',len(result),round(time.time()-started,1))

