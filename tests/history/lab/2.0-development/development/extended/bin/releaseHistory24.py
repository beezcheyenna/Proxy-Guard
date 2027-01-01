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


def walk(p):
    r={}
    for x in p.rglob('*'):
        assert not x.is_symlink()
        if x.is_file():r[str(x.relative_to(p))]=sha(x)
    return r,hashlib.sha256(''.join(k+v for k,v in sorted(r.items())).encode()).hexdigest()
old=P(os.environ['PRIOR']);v=w;bv=read(dest/'build-validation.json')
assert sha(old/'baseline/1x-repaired.tar.gz')==bv['baseline_archive_sha256']
current,digest=walk(v/'src')
assert digest==bv['source']['source_digest']=='0c441a905c37f65376236119f035628ca7c42df8c662609c133a4d8203bce5c7' and len(current)==387
stages=[('repaired',old/'baseline/src',bv['repaired_tree_sha256']),('first-native',old/'opt/src-v7','1a7bfb22328899391d7a2825b72d6113eaff2c10bd4b56ccd2630a1ee6dda4ec')]
for name,dir in [('initial-optimized','next17'),('installer','release17'),('pending','final17'),('runtime','core17'),('clock','check17'),('before-listener','qual17'),('listener','fresh17'),('heartbeat','other17'),('preinstall','clean17')]:
 b=w.parent/dir
 stages.append((name,b/'src',read(b/'artifacts/v14/gnu17-set.json')['source_digest']))
records=[]
for name,root,h in stages:
 a,x=walk(root)
 assert x==h,(name,x,h)
 if name=='repaired':assert len(a)==359
 rows=[]
 for k in sorted(a.keys()|current.keys()):
    if a.get(k)==current.get(k):continue
    assert not k.startswith(('package/root/www/','package/root/usr/lib/lua/luci/i18n/','package/root/usr/share/proxy-guard/','docs/','.github/','LICENSE'))and not k.endswith(('.lmo','.md','.po','.pot'))
    rows.append(dict(path=k,change='removed'if k not in current else 'added'if k not in a else 'modified',previous_sha256=a.get(k),release_sha256=current.get(k)))
 table('release-vs-'+name,rows)
 c=collections.Counter(r['change']for r in rows);assert len(a)+c['added']-c['removed']==len(current)
 records.append(dict(stage=name,sha256=x,files=len(a),differing_files=len(rows),changed_package_files=sum(r['path'].startswith('package/')for r in rows),test_files=sum(r['path'].startswith('tests/')for r in rows),changes=dict(c)))
 new_files={'package/root/usr/lib/proxy-guard/worker.lua','tests/heartbeat_api_test.lua'}
 if name=='preinstall':assert {q['path']for q in rows}==new_files
 if name=='heartbeat':assert {q['path']for q in rows}==new_files|{'package/Makefile','tests/native_package_replacement.py'}
 if name=='listener':assert {q['path']for q in rows}==new_files|{'package/Makefile','tests/native_package_replacement.py','tests/heartbeat_api_test.lua','package/root/usr/lib/proxy-guard/extensions.lua'}
 if name in ('runtime','clock','before-listener'):
    delta=["package/root/usr/lib/proxy-guard/fast-state.uc","package/root/usr/lib/proxy-guard/fast-watch.uc","tests/fast_state_test.uc","tests/native_listener_pressure.py"]
    delta+=["package/Makefile","tests/native_package_replacement.py"]
    if name!='before-listener':delta+=['tests/native016_pending.py','tests/native_set_expiry_precision.py']
    assert {q['path']for q in rows}==set(delta)|new_files|{'package/root/usr/lib/proxy-guard/extensions.lua'}
 print(name,len(a),len(rows),dict(c))
save('release-source-history',dict(release=digest,files=len(current),comparisons=records))
