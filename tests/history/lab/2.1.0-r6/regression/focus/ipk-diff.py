if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,os,sys,json,hashlib
from pathlib import Path as P
s=P('scripts/ipk.py').read_text()
exec(s[:s.index("a,b=ipk(")])
r5=P(os.environ['R5'])/'candidate'
new=P('candidate')
pkgs=[next(d.glob('*.ipk')) for d in (r5,new)]
assert hashlib.sha256(pkgs[0].read_bytes()).hexdigest()=='8fa64fa3e44b644eaf585f3790c19500daca876917953e0440909d4a8b1470a4'
assert hashlib.sha256(pkgs[1].read_bytes()).hexdigest()==json.loads(P('candidate/result.json').read_text())['sha256']
a,b=ipk(r5),ipk(new)
assert set(a)==set(b) and all(a[k][0]==b[k][0] for k in a)
changes={k for k in b if a[k]!=b[k]}
diff={k.split('/')[-1]for k in changes}
print(len(a),'archive entries',len(changes),'changed',sorted(diff))
assert diff=={'control','core.lua','overview.js','proxy_guard_observe.so'} and len(changes)==4
for k in changes:
 x,y=a[k][1],b[k][1]
 if k.endswith('/control'):
  def fields(s):return dict(l.split(b': ',1) for l in s.splitlines() if b': ' in l)
  oa,nb=fields(x),fields(y)
  assert oa.keys()==nb.keys() and {k for k in oa if oa[k]!=nb[k]}<={b'Version',b'Installed-Size'}
  assert oa[b'Version']==b'2.1.0-5' and nb[b'Version']==b'2.1.0-6'
 if k.endswith('/core.lua'):assert x.replace(b'M.PACKAGE_RELEASE = 5',b'M.PACKAGE_RELEASE = 6')==y
 if k.endswith('/overview.js'):assert x.replace(b'2.1.0 (r5)',b'2.1.0 (r6)')==y
 if k.endswith('proxy_guard_observe.so'):assert y==P('native/proxy_guard_observe.so').read_bytes()
 if k.endswith('/fast-watch.uc'):assert y==P('src/package/root/usr/lib/proxy-guard/fast-watch.uc').read_bytes()
with open('report/ipk-r5-r6.tsv','w')as f:
 w=csv.writer(f,delimiter='\t',lineterminator='\n')
 w.writerow(['path','mode','r5','r6','changed'])
 for k in sorted(b):
  w.writerow([k,oct(a[k][0]),*[hashlib.sha256(h[k][1] or b'').hexdigest()for h in (a,b)],int(k in changes)])
print('PASS dependencies, defaults, transport and firewall payloads, modes, package files')
