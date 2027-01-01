if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';dest.mkdir(exist_ok=True);release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')

import stat,tarfile,ast
from pathlib import PurePosixPath
prior=P(os.environ['PRIOR'])
assert w==prior/'opt/deliver17'
other=prior/'opt/steady17';precision='tests/native_set_expiry_precision.py';test='tests/native016_pending.py'
checks=[]
def catalog(x,h,m):
    b=x/'artifacts/v14';g=b/'gnu17-set';z=read(b/'gnu17-set.json')
    assert z['source_digest']==z['snapshot_digest']==h and z['manifest_sha256']==sha(g/'SHA256SUMS')==m and not z['test_updates']
    p=x/'src'
    tree={str(k.relative_to(p)):(sha(k),stat.S_IMODE(k.stat().st_mode)) for k in p.rglob('*') if k.is_file()}
    assert not any(k.is_symlink() for k in p.rglob('*'))
    assert len(tree)==387 and {k:q[0] for k,q in tree.items()}==z['files']
    assert hashlib.sha256(''.join(k+v[0] for k,v in sorted(tree.items())).encode()).hexdigest()==h
    assert all((x/'build/src-v14'/k).read_bytes()==(p/k).read_bytes()for k in tree)
    listed={n:s for s,n in (x.split('  ')for x in (g/'SHA256SUMS').read_text().splitlines())}
    assert len(listed)==12 and set(listed)|{'SHA256SUMS'}=={k.name for k in g.iterdir()}
    assert all(sha(g/n)==v for n,v in listed.items())
    archive='proxy-guard-source-2.0.0-r1.tar.gz'
    assert listed[archive]==z['archive_sha256']
    a={};dirs={};root='Proxy-Guard-2.0.0'
    with tarfile.open(g/archive,'r:gz')as fp:
        for e in fp:
            parts=PurePosixPath(e.name).parts
            assert parts[0]==root and '..'not in parts and (e.isfile()or e.isdir())
            n='/'.join(parts[1:])
            assert n not in a and n not in dirs
            if e.isdir():dirs[n]=(e.mode,e.uid,e.gid,e.mtime);continue
            assert e.mode==(0o755 if tree[n][1]&0o111 else 0o644)
            a[n]=(hashlib.sha256(fp.extractfile(e).read()).hexdigest(),e.mode,e.uid,e.gid,e.mtime)
    assert len(a)==378 and {k:v[0] for k,v in a.items()}=={k:v[0] for k,v in tree.items()if not k.startswith('.github/')}
    return tree,a,dirs,listed
base=catalog(other,'0c441a905c37f65376236119f035628ca7c42df8c662609c133a4d8203bce5c7','530d321af619ecd26d4537d8a2ac49fab2d738ba5cbe41e13b7998c91c18ddfc')
final=catalog(w,'f16378341bea073ebf349af41185bfe6b3557cfe25d6a9cdab38600e605bce31','c927a3508c2bc09f46a2ea1326c8d0399188ee6d4e2d22fa07859cc937759fe5')
changes=set(["package/Makefile","tests/native_browser_save_only.js","tests/vm_boot_guard.py"])
for i,(u,v) in enumerate(zip(base,final)):
    assert set(u)==set(v)
    expected=(changes if i<2 else set()if i==2 else set(v)-{'proxy-guard-local.pem'})
    assert {k for k in u if u[k]!=v[k]}==expected
    if i<2:assert all(u[k][1:]==v[k][1:]for k in expected)
rows=[]
for k in sorted(final[-1]):
    rows.append(dict(file=k,earlier_sha256=base[-1][k],release_sha256=final[-1][k],unchanged=base[-1][k]==final[-1][k]))
table('release-identity',rows)
assert sha(release/'proxy-guard-source-2.0.0-r1.tar.gz')=='c97d0a4b4b46db9bbc2054971dc355a48448a3068869210637f5ff7b65d0b73e'
save('release-source-comparison',dict(earlier_tree_sha256='0c441a905c37f65376236119f035628ca7c42df8c662609c133a4d8203bce5c7',delivered_tree_sha256='f16378341bea073ebf349af41185bfe6b3557cfe25d6a9cdab38600e605bce31',changed=sorted(changes),archive_files=len(final[1]),matching_installers=0,matching_key=True,matching_native_files=read(dest/'runtime-validation.json')['native_files_unchanged'],reason='Uninstall avoids restarts on early abort and recognizes resolved APK edit conflicts. Two test fixtures changed. Installed files and native code match the earlier package.'))
print('archive comparison',len(final[1]),len(changes),'files changed')
