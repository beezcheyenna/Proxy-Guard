if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'ready20';dest.mkdir(exist_ok=True);release=o/'gnu17-set'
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
assert w==prior/'opt/core17'
other=prior/'opt/qual17';precision='tests/native_set_expiry_precision.py';test='tests/native016_pending.py'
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
base=catalog(w,'fb5d2cce28324afa07fb67a02d9358105b19ef76dcb5102809fdd9ea40cd2c01','956d93f2d532b933e7b2f91d441791c5b9c874917bd756c686dee150ca507f19')
final=catalog(other,'a1d550657f8a976a34990c0d6e214ebf7f195f60aedde15ad8e008c9f293cec9','a512dbabc6150f50578d4ff2b82ec6691ab73f86d1778bce77e6f3f1b84b313f')
for i,(u,v) in enumerate(zip(base,final)):
    assert set(u)==set(v)
    expected=({test,precision}if i<2 else set()if i==2 else {'proxy-guard-source-2.0.0-r1.tar.gz'})
    assert {k for k in u if u[k]!=v[k]}==expected
    if i<2:assert all(u[k][1:]==v[k][1:]for k in expected)
s=(w/'src'/test).read_text();t=(other/'src'/test).read_text()
assert s.count('updated_uptime\']>before')==t.count('updated_uptime\']>before')==2
assert t.count(' wait_status_tick(before)')==2
def extract(src):
    body=ast.parse(src)
    for k in ast.walk(body):
        if isinstance(k,ast.Try):
            k.body=[n for n in k.body if not (isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=='wait_status_tick')]
    body.body=[n for n in body.body if not (isinstance(n,ast.FunctionDef) and n.name in ('wait_status_tick','wait_lan_ipv6'))and not (isinstance(n,ast.Expr)and isinstance(n.value,ast.Call)and isinstance(n.value.func,ast.Name) and n.value.func.id=='wait_lan_ipv6')]
    return ast.dump(body)
assert extract(s)==extract(t)
assert t.count('wait_lan_ipv6()')==2 and t.count("h.cmd('cat /proc/net/if_inet6', 5)")==1
def fixed(src):
    t=ast.parse(src)
    return [ast.dump(k) for k in t.body if not(isinstance(k,ast.FunctionDef)and k.name in ('send','receive_nonce'))]
u=(w/'src'/precision).read_text();v=(other/'src'/precision).read_text()
assert fixed(u)==fixed(v)
assert v.count('deadline = time.monotonic() + 0.07')==1 and 'client.settimeout(remaining)' in v
assert u.count('client.settimeout(.07)')==v.count('client.settimeout(.07)')==1
assert 'received = receive_nonce(client, nonce)'in v
assert len([k for k in ast.walk(ast.parse(u))if isinstance(k,ast.Assert)])==len([k for k in ast.walk(ast.parse(v))if isinstance(k,ast.Assert)])
assert (other/'opt/proto/native_set_expiry_precision.py').read_text()==v
ob=other/'artifacts/v14';g=ob/'gnu17-set'
assert read(o/'package-check.json')==read(ob/'package-check.json')
for n,h in sorted(final[-1].items()):
    if n.endswith('tar.gz'):continue
    assert (release/n).read_bytes()==(g/n).read_bytes()
    checks.append(dict(filename=n,sha256=h,bytes=(g/n).stat().st_size,identical=True))
assert len(checks)==11 and sum(p['filename'].endswith('apk')for p in checks)==sum(p['filename'].endswith('ipk')for p in checks)==5
table('release-identity',checks)
save('release-source-comparison',dict(test_input_tree_sha256='fb5d2cce28324afa07fb67a02d9358105b19ef76dcb5102809fdd9ea40cd2c01',delivered_tree_sha256='a1d550657f8a976a34990c0d6e214ebf7f195f60aedde15ad8e008c9f293cec9',original_source_archive_sha256=base[-1]['proxy-guard-source-2.0.0-r1.tar.gz'],delivered_source_archive_sha256=final[-1]['proxy-guard-source-2.0.0-r1.tar.gz'],changed_files={k:dict(before=base[0][k][0],after=final[0][k][0])for k in (test,precision)},identical_archives_except_two_tests=True,archived_files=len(base[1]),full_tree_files=len(base[0]),matching_installers=10,matching_key=True,original_packet_timeouts_and_product_assertions_unchanged=True,relates_to=['boundary/001','pendingCheck/005','precision/000'],scope='Waiting for the next status tick and for a usable LAN IPv6 address precedes each relevant assertion. Discarding replies from earlier sequence numbers consumes the same 70 ms UDP budget.'))
print('PASS 10 identical packages, same signing public key, two test file changes, identical application payloads')
