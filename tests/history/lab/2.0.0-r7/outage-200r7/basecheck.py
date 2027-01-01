if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,sys
H=json.loads(P('inventory/bases.json').read_text());B=json.loads(P('inventory/initial.json').read_text())
D={}
for f,(typ,h,n,_) in H.items():
 with P(f).open('rb')as o:x=hashlib.file_digest(o,'sha256').hexdigest()
 assert x==h==B['observed'][f]and P(f).stat().st_size==n
 D[f]=x
P('report/'+sys.argv[1]+'.json').write_text(json.dumps(dict(matching=len(D),observed=D),indent=1))
print('Verified',len(D))
