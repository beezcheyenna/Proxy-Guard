if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,os,sys,json,hashlib
from pathlib import Path as P
s=P('scripts/ipk.py').read_text()
exec(s[:s.index("a,b=ipk(")])
r5=P(os.environ['R7'])/'candidate'
new=P('candidate')
pkgs=[next(d.glob('*.ipk')) for d in (r5,new)]
assert hashlib.sha256(pkgs[0].read_bytes()).hexdigest()=='dd80f7835dc2ce4c542d8c7f9c57359350bf5955b4a43ffb36f403600c521ccf'
assert hashlib.sha256(pkgs[1].read_bytes()).hexdigest()==json.loads(P('candidate/result.json').read_text())['sha256']
a,b=ipk(r5),ipk(new)
assert set(a)==set(b) and all(a[k][0]==b[k][0] for k in a)
changes={k for k in b if a[k]!=b[k]}
diff={k.split('/')[-1]for k in changes}
print(len(a),'archive entries',len(changes),'changed',sorted(diff))
assert diff=={'control','core.lua','overview.js','proxy_guard_native.so','proxy-guard-core'} and len(changes)==5
for k in changes:
 x,y=a[k][1],b[k][1]
 if k.endswith('/control'):
  def fields(s):return dict(l.split(b': ',1) for l in s.splitlines() if b': ' in l)
  oa,nb=fields(x),fields(y)
  assert oa.keys()==nb.keys() and {k for k in oa if oa[k]!=nb[k]}<={b'Version',b'Installed-Size'}
  assert oa[b'Version']==b'2.1.0-7' and nb[b'Version']==b'2.1.0-8'
 if k.endswith('/core.lua'):assert x.replace(b'M.PACKAGE_RELEASE = 7',b'M.PACKAGE_RELEASE = 8')==y
 if k.endswith('/overview.js'):assert x.replace(b'2.1.0 (r7)',b'2.1.0 (r8)')==y
 if k.endswith(('proxy_guard_native.so','proxy-guard-core')): assert y==(P('native')/P(k).name).read_bytes()
 if k.endswith('/fast-watch.uc'):assert y==P('src/package/root/usr/lib/proxy-guard/fast-watch.uc').read_bytes()
with open('report/ipk-r7-r8.tsv','w')as f:
 w=csv.writer(f,delimiter='\t',lineterminator='\n')
 w.writerow(['path','mode','r7','r8','changed'])
 for k in sorted(b):
  w.writerow([k,oct(a[k][0]),*[hashlib.sha256(h[k][1] or b'').hexdigest()for h in (a,b)],int(k in changes)])
print('PASS dependencies, defaults, transport and firewall payloads, modes, package files')
