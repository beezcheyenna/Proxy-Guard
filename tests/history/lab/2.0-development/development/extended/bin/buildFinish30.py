if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,json,csv,re
w=P(os.environ['W']);o=P(os.environ['out']);d=o/'results'
assert P.cwd()==w and w in o.parents and o.name=='v14'
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_bytes())
def write(n,v):(d/(n+'.json')).write_text(json.dumps(v,indent=1,ensure_ascii=False)+'\n')
tag='v14';subset='gnu17-set';rev='v14d';bundle=o/subset
components=read(o/'package-check.json')
src=read(o/(subset+'.json'))
assert src['source_digest']=='0ef47da21eb037bbbcc71212f7708d4d8083339d599af1dc3cd887ea329877df'
assert src['test_updates']==[] and src['snapshot_digest']=='0ef47da21eb037bbbcc71212f7708d4d8083339d599af1dc3cd887ea329877df'
assert len(src['files'])==387 and src['included_files']==378
for name,b in src.pop('files').items():
 assert sha(w/'src'/name)==b
assert sha(bundle/'SHA256SUMS')==src['manifest_sha256']
listed={line.split('  ')[1]:line.split('  ')[0]for line in (bundle/'SHA256SUMS').read_text().splitlines()}
assert len(listed)==12 and len(list(bundle.iterdir()))==13
for k,v in listed.items(): assert sha(bundle/k)==v
assert listed['proxy-guard-local.pem']==components['public_sha256']
assert listed['proxy-guard-source-2.0.0-r1.tar.gz']==src['archive_sha256']
first=w/'logs'/('archive-rebuild-'+rev+'.log');second=w/'logs'/('recipe-'+rev+'.log')
targets=[]
for name,r in components['packages'].items():
 arch=r['arch']; rel='25' if name.endswith('.apk')else'24';desc=rel+'-'+arch
 assert listed[name]==r['sha256']and len(r['binaries'])==3 and r['files']==103
 assert f'PASS {desc}' in first.read_text().splitlines()
 assert f'PASS {desc} Makefile preparation and compile match all 3 shipping binaries' in second.read_text()
 if rel=='25': assert r['verified'] and r['missing_key_rejected'] and r['corruption_rejected']
 for binary,data in r['binaries'].items():
  assert data['bits']==64 and data['bind_now'] and data['nx_stack'] and data['relro']
  f=w/'build'/('rebuild-'+rev)/('C-'+desc)/'stripped'/P(binary).name
  assert sha(f)==data['sha256']
 rebuilt=w/'build'/('rebuild-'+rev)/'pkg'/desc/name
 assert sha(rebuilt)==listed[name]
 tests=w/'build'/('network-abi-'+tag)/(desc+'.log')
 load=w/'logs'/('load-'+desc+'-'+tag+'.log')
 assert 'PASS '+rel+' '+arch+' ' in load.read_text()
 assert 'PASS SOCKS5h, parallel HTTPS' in tests.read_text()and 'PASS input checks, UDP retry' in tests.read_text()
 sig=w/'build'/('sig-'+tag)/(desc+'.log')
 assert 'PASS 376 native signature comparisons' in sig.read_text()
 targets.append(dict(native_signature_cases=376,signature_log_sha256=sha(sig),architecture=arch,format=rel=='25'and'APK'or'IPK',filename=name,bytes=r['bytes'],sha256=r['sha256'],native_ELF64=3,system_loader=True,TLS=True,SOCKS5h=True,UDP=True,reproducible=True,verify_signature=r.get('verified',''),reject_corruption=r.get('corruption_rejected',''),reject_missing_key=r.get('missing_key_rejected',''),network_log_sha256=sha(tests),loader_log_sha256=sha(load)))
assert len(targets)==10
with (d/'builds.csv').open('w',encoding='utf-8-sig',newline='')as f:
 out=csv.DictWriter(f,list(targets[0]));out.writeheader();out.writerows(targets)
unsupported=re.findall(r'^PASS unsupported target rejected (.+)$',second.read_text(),re.M)
assert len(unsupported)==4
post=w/'logs/postinst-v14.log';assert '9 postinst cases, unexpected 0' in post.read_text()
u=w.parent/'verified17/artifacts/v14/unit';unit={f.name:sha(f)for f in u.glob('*.log')if f.read_text().startswith('PASS')}
assert len(unit)==4,(unit,str(u))
san=w.parent/'verified17/net-v17/network-results.txt';assert 'PASS local network module tests' in san.read_text()
sources={n:sha(w.parent/'verified17/net-v17/package/src'/n)for n in ('net.c','net-https.c','net-udp.c','net.h','pg.h','common.c','native.c','signature.c')}
assert 'ERROR SUMMARY: 0 errors' in san.read_text() and 'ERROR: AddressSanitizer' not in san.read_text() and 'runtime error:' not in san.read_text()
artifacts=w/'logs'/('release-tools-'+tag+'.log')
assert artifacts.read_text().count('PASS SDK install recipe')==5 and artifacts.read_text().count('PASS')==10
assert all(v==sha(w/'src/package/src'/k)for k,v in sources.items())
write('build-validation',dict(version='2.0.0',release=1,source=src,repaired_tree_sha256='ea297dad184d0f503e647d9939d1715b3075edb64beb848d2eea49725b581a4a',baseline_archive_sha256='e72e7ccc3258c3600a5a2f285e417412b592a976ee2abf9d82347d4a70733f24',public_key_sha256=components['public_sha256'],rebuild=sha(first),makefile_replay=sha(second),unsupported_targets_rejected=unsupported,postinst_cases=9,postinst_log_sha256=sha(post),network_instrumented={'components':sources,'ASan':True,'UBSan':True,'Valgrind':True,'test_log_sha256':sha(san)},browser_units=unit))
write('package-check',components)
print('builds',len(targets),'source',src['source_digest'],'tests',len(unit))
