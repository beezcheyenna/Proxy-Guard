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
previous=P(os.environ['PRIOR'])/'opt/steady17'
assert w==P(os.environ['PRIOR'])/'opt/deliver17'
delta=set()
files=set(["package/Makefile","tests/native_browser_save_only.js","tests/vm_boot_guard.py"])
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
assert a=='0c441a905c37f65376236119f035628ca7c42df8c662609c133a4d8203bce5c7' and b=='f16378341bea073ebf349af41185bfe6b3557cfe25d6a9cdab38600e605bce31'
old=previous/'artifacts/v14/gnu17-set'
assert sha(old/'SHA256SUMS')=='530d321af619ecd26d4537d8a2ac49fab2d738ba5cbe41e13b7998c91c18ddfc' and sha(release/'SHA256SUMS')=='c927a3508c2bc09f46a2ea1326c8d0399188ee6d4e2d22fa07859cc937759fe5'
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

def diff(a,b):
 assert set(a)==set(b)
 return {k for k in a if a[k]!=b[k]}
def digest_ipk(x,c):
 entries={};contents={};size=0
 with tarfile.open(fileobj=io.BytesIO(x['data.tar.gz']))as a:
  for q in a:
   key=str(P(q.name))
   assert key not in entries
   entries[key]=(q.mode,q.type,q.uid,q.gid,q.linkname,q.mtime)
   if q.isfile():
    data=a.extractfile(q).read()
    size+=len(data);contents[key]=H(data)
    assert q.size==len(data)
 assert ('Installed-Size: '+str(size)+'\n').encode()in c['control'][0]
 return entries,contents,size
def digest_apk(x):
 paths={};contents={};size=0
 for entry in x['paths']:
  pre=entry.get('name','');assert pre not in paths
  paths[pre]={k:v for k,v in entry.items()if k!='files'}
  for f in entry.get('files',[]):
   key=str(P(pre)/f['name'])
   assert key not in paths
   paths[key]={k:v for k,v in f.items()if k not in ('hash','size')}
   if 'hash'in f:
    contents[key]=f['hash'];size+=f['size']
 assert x['info']['installed-size']==size
 return paths,contents,size
rows=[]
for f in sorted(release.iterdir()):
 if f.suffix not in ('.ipk','.apk'):continue
 g=old/f.name;assert sha(f)!=sha(g)
 if f.suffix=='.ipk':
  x,u=ipk(g);y,v=ipk(f)
  assert not diff(x,y) and diff(u,v)=={'prerm'}
  prior_hook=u['preinst'][0];hook=v['preinst'][0]
  assert v['preinst'][1]==u['preinst'][1]==0o755
  assert u['prerm'][1]==v['prerm'][1]==0o755
  assert re.sub(rb'Installed-Size: \d+',b'',u['control'][0])==re.sub(rb'Installed-Size: \d+',b'',v['control'][0])
  ctl0=u['prerm'][0];ctl=v['prerm'][0];m1,h1,n1=digest_ipk(x,u);m2,h2,n2=digest_ipk(y,v)
 else:
  x=apk(g);y=apk(f)
  assert diff(x,y)=={'scripts','info'}
  assert diff(x['info'],y['info'])=={'hashes'}
  assert diff(x['scripts'],y['scripts'])=={'pre-deinstall'}
  ctl0=x['scripts']['pre-deinstall'].encode()
  for base in (x,y):assert base['scripts']['pre-install'].replace('#!/bin/sh\n','#!/bin/sh\nexport PKG_UPGRADE=1\n',1)==base['scripts']['pre-upgrade']
  prior_hook=x['scripts']['pre-install'].encode();hook=y['scripts']['pre-install'].encode()
  ctl=y['scripts']['pre-deinstall'].encode();m1,h1,n1=digest_apk(x);m2,h2,n2=digest_apk(y)
 assert b'status.apply_busy===true' in hook and hook==prior_hook
 assert b'rollback_pending' in hook and b'pg_pkg_attempt' in hook
 sp.run(['sh','-n'],input=hook,check=True)
 assert b'pg_services_touched' not in ctl0
 assert ctl.count(b'pg_services_touched=0')==1 and ctl.count(b'pg_services_touched=1')==2
 assert b'[ "$pg_services_touched" = 1 ] || return 0' in ctl
 expected=ctl
 for orig,added in [["    pg_begin_removal() {\n        PG_SETUP_PREINSTALL=1 ucode -e '\nimport { open, lstat } from \"fs\";","    pg_begin_removal() {\n        pg_removal_apk=0\n        command -v apk >/dev/null 2>&1 && pg_removal_apk=1\n        PG_REMOVE_APK=$pg_removal_apk PG_SETUP_PREINSTALL=1 ucode -e '\nimport { open, lstat, popen, readfile } from \"fs\";"],["    let rc=system([\"lua\",\"/usr/lib/proxy-guard/setup-main.lua\",\"boot\"]);\n    if (!lstat(pending)) {\n        if (rc!==0) exit(1);\n        break;\n    }","    let worker=popen(\"exec lua /usr/lib/proxy-guard/setup-main.lua boot\",\"r\");\n    if (!worker) exit(1);\n    let reply=worker.read(\"all\"), rc=worker.close();\n    if (!lstat(pending)) {\n        if (rc!==0) {\n            // apk unlinks the package even on a pre-deinstall error. A\n            // resolved conflict leaves the newer UCI edit in place. Only\n            // that explicit result can complete an otherwise clean removal.\n            if (getenv(\"PG_REMOVE_APK\")!==\"1\" || rc!==1 || !reply) exit(1);\n            let status=json(reply);\n            if (status.ok!==false || status.phase!==\"conflict\" ||\n                status.error!==\"configuration_changed\") exit(1);\n            let current=readfile(\"/etc/config/proxy_guard\",65537);\n            if (!current || length(current)>65536) exit(1);\n        }\n        break;\n    }"]]:
  assert expected.count(added.encode())==1
  expected=expected.replace(added.encode(),orig.encode())
 assert b'\n'.join(l for l in expected.split(b'\n') if not any(t in l for t in [b'pg_services_touched',b'# A rejected preflight',b'# again would trigger']))==ctl0
 assert ctl.count(b'pg_wait_role_exit ||')==2 and ctl.count(b'pg_begin_removal')==3 and b'pending.json'in ctl
 assert b'sleep(100)'in ctl and b'setup-watch.uc' in ctl
 sp.run(['sh','-n'],input=ctl,check=True)
 assert m1==m2 and diff(h1,h2)==delta and n2-n1==sum((w/'src/package/root'/k).stat().st_size-(previous/'src/package/root'/k).stat().st_size for k in delta)
 arch=f.stem.split('_',1)[1]if f.suffix=='.apk'else f.stem.split('-1_',1)[1]
 folder=('25-'if f.suffix=='.apk'else'24-')+arch
 for src,h in [(w,h2),(previous,h1)]:
  contents=read(src/'pkg'/folder/'files.json')['luci-app-proxy-guard']['files']
  metadata={'lib/apk/packages/luci-app-proxy-guard.'+s for s in ('list','conffiles','conffiles_static')} if f.suffix=='.apk'else set()
  assert set(h)-set(contents)==metadata and len(contents)==103 and contents=={k:v for k,v in h.items() if k not in metadata}
  for k in delta:assert sha(src/'src/package/root'/k)==h[k]
  for name in ['usr/libexec/proxy-guard-core','usr/lib/lua/proxy_guard_native.so','usr/lib/ucode/proxy_guard_observe.so']:
   assert sha(src/'builds'/('C-'+folder)/'stripped'/P(name).name)==h[name]
 rows.append(dict(filename=f.name,architecture=arch,earlier_sha256=sha(g),final_sha256=sha(f),old_removal_hook_sha256=H(ctl0),new_removal_hook_sha256=H(ctl),preinst_before_sha256=H(prior_hook),preinst_after_sha256=H(hook),unchanged_installed_files=103,unchanged_native_files=3,additional_bytes=n2-n1,modified=' '.join(sorted(delta))))
assert len(rows)==10 and len({r['architecture']for r in rows})==5
table('runtime-changes',rows)
table('source-changes',[dict(file=k,previous_sha256=A[k][0],updated_sha256=B[k][0])for k in sorted(files)])
save('runtime-validation',dict(previous_source=a,source=b,previous_manifest=sha(old/'SHA256SUMS'),release_manifest=sha(release/'SHA256SUMS'),packages=len(rows),modified=sorted(delta),native_files_unchanged=sum(v['unchanged_native_files']for v in rows),installed_files_each=103,package_hooks_unchanged=False,changed_hooks={'IPK':'prerm','APK':'pre-deinstall'}))
print('PASS package comparison',len(rows),len(files),'changed sources')
