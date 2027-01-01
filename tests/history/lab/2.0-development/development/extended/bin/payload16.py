if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')

import io,subprocess as sp,tarfile
previous=P(os.environ['SOLID'])
assert previous==P(os.environ['PRIOR'])/'opt/next17' and w==P(os.environ['PRIOR'])/'opt/final17'
files={'package/Makefile','tests/native_package_replacement.py'}
def tree(base):
 roots=base/'src'
 items={str(f.relative_to(roots)):(sha(f),f.stat().st_mode&511) for f in sorted(roots.rglob('*'))if f.is_file()}
 source=hashlib.sha256(''.join(k+v[0] for k,v in sorted(items.items())).encode()).hexdigest()
 index=read(base/'artifacts/v14/gnu17-set.json')
 assert index['source_digest']==source and index['files']=={k:it[0] for k,it in items.items()}
 return items,source
A,a=tree(previous);B,b=tree(w)
assert set(A)==set(B) and {k for k in A if A[k]!=B[k]}==files
assert all(A[k][1]==B[k][1] for k in A)
assert a=='424d5fcd5b512312874d5718c263a54d9a23638fa8be7f1f860f9fa15fff4bb4' and b=='247c791255f0d85ed1d9646d0a0f8e07cef3bc9c1783a403e3a60f4e0776b0b3'
assert 'pg_wait_role_exit' not in (previous/'src/package/Makefile').read_text()
assert (w/'src/package/Makefile').read_text().count('pg_wait_role_exit ||')==2
old=previous/'artifacts/v14/gnu17-set'
assert sha(old/'SHA256SUMS')=='dc5877b6327835c97a0e8e2d4f01a04b28d09edf830439f9d3546622e5c42f13'and sha(release/'SHA256SUMS')=='2b4ab01f14d7a1dc158b5d5ab7867c4dcd893da2272ab361c6431e11804da838'
for path in (old,release):
 sp.run(['sha256sum','-c','--strict','SHA256SUMS'],check=True,stdout=sp.PIPE,cwd=path)
 checksums={line.split('  ')[1]:line.split('  ')[0]for line in (path/'SHA256SUMS').read_text().splitlines()}
 assert set(checksums)=={f.name for f in path.iterdir()if f.name!='SHA256SUMS'} and len(checksums)==12
assert sorted(p.name for p in old.iterdir())==sorted(p.name for p in release.iterdir())
assert sha(old/'proxy-guard-local.pem')==sha(release/'proxy-guard-local.pem')
def ipk(p):
 with tarfile.open(p)as a:
  top={P(q.name).name:a.extractfile(q).read() for q in a if q.isfile()}
 assert set(top)=={'data.tar.gz','debian-binary','control.tar.gz'}
 with tarfile.open(fileobj=io.BytesIO(top.pop('control.tar.gz')))as b:
  ctl={P(q.name).name:(b.extractfile(q).read(),q.mode)for q in b if q.isfile()}
 return top,ctl
def apk(p):
 return json.loads(sp.check_output([os.environ['apk'],'adbdump','--format','json',str(p)]))
def H(blob):return hashlib.sha256(blob).hexdigest()
rows=[]
for f in sorted(release.iterdir()):
 if f.suffix not in ('.ipk','.apk'):continue
 g=old/f.name;assert sha(f)!=sha(g)
 if f.suffix=='.ipk':
  x,u=ipk(g);y,v=ipk(f)
  assert x==y and set(u)==set(v) and {k for k in u if u[k]!=v[k]}=={'prerm'}
  assert u['prerm'][1]==v['prerm'][1]==0o755
  before=u['prerm'][0];after=v['prerm'][0]
  payload=H(y['data.tar.gz']);method='IPK data.tar.gz';hook='prerm'
 else:
  x=apk(g);y=apk(f)
  assert set(x)==set(y)=={'paths','info','scripts'} and x['paths']==y['paths']
  assert set(x['info'])==set(y['info']) and {k for k in x['info']if x['info'][k]!=y['info'][k]}=={'hashes'}
  assert set(x['scripts'])==set(y['scripts']) and {k for k in x['scripts'] if x['scripts'][k]!=y['scripts'][k]}=={'pre-deinstall'}
  hook='pre-deinstall'
  before=x['scripts'][hook].encode();after=y['scripts'][hook].encode()
  payload=H(json.dumps(y['paths'],sort_keys=True).encode());method='APK path data, ACLs and file checksums'
 assert b'pg_wait_role_exit'not in before and after.count(b'pg_wait_role_exit ||')==2 and after.count(b'pg_begin_removal')==3 and b'pending.json'in after
 assert b'sleep(100)'in after and b'setup-watch.uc' in after
 sp.run(['sh','-n'],input=after,check=True)
 arch=f.stem.split('_',1)[1]if f.suffix=='.apk'else f.stem.split('-1_',1)[1]
 folder=('25-'if f.suffix=='.apk'else'24-')+arch
 assert sha(w/'pkg'/folder/'files.json')==sha(previous/'pkg'/folder/'files.json')
 contents=read(w/'pkg'/folder/'files.json')['luci-app-proxy-guard']['files']
 assert len(contents)==103
 programs=['usr/libexec/proxy-guard-core','usr/lib/lua/proxy_guard_native.so','usr/lib/ucode/proxy_guard_observe.so']
 for name in programs:
  assert sha(w/'builds'/('C-'+folder)/'stripped'/P(name).name)==sha(previous/'builds'/('C-'+folder)/'stripped'/P(name).name)==contents[name]
 rows.append(dict(filename=f.name,architecture=arch,earlier_sha256=sha(g),final_sha256=sha(f),earlier_hook_sha256=H(before),final_hook_sha256=H(after),changed_hook=hook,unchanged_installed_files=103,native_files=3,comparison=method,shared_content_hash=payload))
assert len(rows)==10 and len({r['architecture']for r in rows})==5
table('installer-changes',rows)
table('source-changes',[dict(file=k,previous_sha256=A[k][0],updated_sha256=B[k][0])for k in sorted(files)])
save('installer-validation',dict(previous_source=a,source=b,previous_manifest=sha(old/'SHA256SUMS'),release_manifest=sha(release/'SHA256SUMS'),packages=len(rows),unchanged_payloads=len(rows),native_files=sum(v['native_files']for v in rows),installed_files_each=103,package_hooks=['prerm','pre-deinstall']))
print('PASS package comparison',len(rows),len(files),'changed sources')
