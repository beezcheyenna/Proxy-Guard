if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,hashlib,csv,collections
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def walk(p):
 a={}
 for item in p.rglob('*'):
  assert not item.is_symlink()
  if not item.is_file():continue
  k=str(item.relative_to(p))
  a[k]=sha(item)
 return a,hashlib.sha256("".join(k+v for k,v in sorted(a.items())).encode()).hexdigest()
a,base=walk(P(os.environ['PRIOR'])/'baseline/src');b,dev=walk(w/'src')
bv=json.loads((dest/'build-validation.json').read_text())
assert base==bv['repaired_tree_sha256'] and dev==bv['source']['source_digest'] and sha(P(os.environ['PRIOR'])/'baseline/1x-repaired.tar.gz')==bv['baseline_archive_sha256']
delta=[]
for k in sorted(set(a)|set(b)):
 if a.get(k)==b.get(k):continue
 assert not k.startswith(('package/root/www/','package/root/usr/lib/lua/luci/i18n/','package/root/usr/share/proxy-guard/','docs/','.github/','LICENSE')) and not k.endswith(('.lmo','.md','.po','.pot'))
 delta.append(dict(path=k,change='removed'if k not in b else 'added'if k not in a else 'modified',repaired_sha256=a.get(k),v2_sha256=b.get(k)))
with (dest/'source-changes.csv').open('w',encoding='utf-8-sig',newline='')as f:
 t=csv.DictWriter(f,list(delta[0]));t.writeheader();t.writerows(delta)
print('independent file hashes',len(a),len(b),collections.Counter(r['change']for r in delta))

a,base=walk(P(os.environ['PRIOR'])/'opt/src-v7');b,dev=walk(w/'src')
bv=json.loads((dest/'build-validation.json').read_text())
assert base=='1a7bfb22328899391d7a2825b72d6113eaff2c10bd4b56ccd2630a1ee6dda4ec' and dev==bv['source']['source_digest'] and sha(P(os.environ['PRIOR'])/'baseline/1x-repaired.tar.gz')==bv['baseline_archive_sha256']
delta=[]
for k in sorted(set(a)|set(b)):
 if a.get(k)==b.get(k):continue
 assert not k.startswith(('package/root/www/','package/root/usr/lib/lua/luci/i18n/','package/root/usr/share/proxy-guard/','docs/','.github/','LICENSE')) and not k.endswith(('.lmo','.md','.po','.pot'))
 delta.append(dict(path=k,change='removed'if k not in b else 'added'if k not in a else 'modified',previous_v2_sha256=a.get(k),v2_sha256=b.get(k)))
with (dest/'optimization-changes.csv').open('w',encoding='utf-8-sig',newline='')as f:
 t=csv.DictWriter(f,list(delta[0]));t.writeheader();t.writerows(delta)
print('independent file hashes',len(a),len(b),collections.Counter(r['change']for r in delta))

a,base=walk(P(os.environ['PRIOR'])/'build/src-v11');b,dev=walk(w/'src')
bv=json.loads((dest/'build-validation.json').read_text())
assert base=='e4cc29c83e2e2540665eaf17da309ec95ff6c219db3b87b2f3bfea71fb3dde78' and dev==bv['source']['source_digest'] and sha(P(os.environ['PRIOR'])/'baseline/1x-repaired.tar.gz')==bv['baseline_archive_sha256']
delta=[]
for k in sorted(set(a)|set(b)):
 if a.get(k)==b.get(k):continue
 assert not k.startswith(('package/root/www/','package/root/usr/lib/lua/luci/i18n/','package/root/usr/share/proxy-guard/','docs/','.github/','LICENSE')) and not k.endswith(('.lmo','.md','.po','.pot'))
 delta.append(dict(path=k,change='removed'if k not in b else 'added'if k not in a else 'modified',previous_round_sha256=a.get(k),v2_sha256=b.get(k)))
with (dest/'final-changes.csv').open('w',encoding='utf-8-sig',newline='')as f:
 t=csv.DictWriter(f,list(delta[0]));t.writeheader();t.writerows(delta)
print('independent file hashes',len(a),len(b),collections.Counter(r['change']for r in delta))

assert set(x['path'] for x in delta)==set('package/src/runtime.c package/src/observe.c package/src/proc-socket.h package/root/usr/lib/proxy-guard/setup-lock.uc package/root/usr/lib/proxy-guard/setup.lua package/root/usr/lib/proxy-guard/setup-rollback.uc package/root/usr/lib/proxy-guard/services.uc tests/native_socket_test.c tests/native_setup.py tests/native_listener_pressure.py tests/native_permit.sh package/root/usr/lib/proxy-guard/passwall-path-sync.uc tests/native_procd_budget.py package/root/usr/lib/proxy-guard/passwall-scope.uc tests/passwall_proof_test.uc tests/orphan_fixture.sh package/src/Makefile package/src/net-udp.c tests/net_loopback.py'.split()),[x["path"]for x in delta]
assert len(a)==384 and len(b)==387

old,h=walk(P(os.environ['PRIOR'])/'src')
assert h=='38fd883466bd15ba4fa7c2bd036ce53db6791a5a222426f4625217b12e41e108'
paths={k for k in set(b)|set(old) if old.get(k)!=b.get(k)}
assert paths=={'package/src/net-udp.c','tests/net_loopback.py','package/root/usr/lib/proxy-guard/services.uc','tests/native_listener_pressure.py'}
with (dest/'candidate-changes.csv').open('w',encoding='utf-8-sig',newline='') as f:
 t=csv.DictWriter(f,['path','previous_candidate_sha256','updated_candidate_sha256']);t.writeheader()
 for k in sorted(paths):t.writerow(dict(path=k,previous_candidate_sha256=old[k],updated_candidate_sha256=b[k]))
