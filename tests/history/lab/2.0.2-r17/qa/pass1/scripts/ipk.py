if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import io,tarfile,hashlib,csv,sys
from pathlib import Path as P
def read(folder):
 package=next(folder.glob('*.ipk'))
 with tarfile.open(package) as tar:
  out={}
  for part in ('control','data'):
   with tarfile.open(fileobj=io.BytesIO(tar.extractfile('./'+part+'.tar.gz').read())) as t:
    for m in t.getmembers():
     if m.isfile():
      name=part+'/'+m.name.removeprefix('./')
      assert name not in out
      out[name]=(oct(m.mode),t.extractfile(m).read())
  return out
base=P(sys.argv[1])
a=read(base/'构建产物/r16');b=read(P('checks/ipk'))
assert a.keys()==b.keys()
rows=[['path','mode','r16','r17','changed']]
sha=lambda data:hashlib.sha256(data).hexdigest()
for n in sorted(a):
 assert a[n][0]==b[n][0]
 x,y=a[n][1],b[n][1];ch=x!=y
 rows.append([n,a[n][0],sha(x),sha(y),int(ch)])
 if ch:
  print(n)
  if n.endswith('/core.lua') or n=='control/control':
   import re
   if n=='control/control':
    assert int(re.search(rb'Installed-Size: ([0-9]+)',y)[1])-int(re.search(rb'Installed-Size: ([0-9]+)',x)[1])==sum(len(b[k][1])-len(a[k][1])for k in a if k.startswith('data/'))
    x,y=[re.sub(rb'Installed-Size: [0-9]+',b'',z) for z in (x,y)]
   assert x.replace(b'PACKAGE_RELEASE = 16',b'PACKAGE_RELEASE = 17').replace(b'2.0.2-16',b'2.0.2-17')==y,n
  else:
   assert n.endswith(('.lmo','proxy_guard_setup.js','proxy_guard_i18n.js','proxy-guard/overview.js')),n
with P('checks/package.tsv').open('w')as f:csv.writer(f,delimiter='\t',lineterminator='\n').writerows(rows)
print('total',len(a),'changed',sum(x[-1] for x in rows[1:]))
