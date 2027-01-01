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


import datetime,sys
name=sys.argv[1]
assert w.name=='verified17' and re.fullmatch(r'checked26[a-z0-9]{1,16}',name)
def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig')as f:return list(csv.DictReader(f))
manifest=sha(release/'SHA256SUMS')
assert manifest=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
checks=read(dest/'build-verification.json')
assert manifest==checks['sha256sums'] and checks['packages']==10 and checks['recompiled_native_files']==30
assert all(sha(release/k['filename'])==k['sha256']for k in sheet('build-verification'))
rem=read(dest/'uninstall-regression.json')
assert rem['sha256sums']==manifest
assert rem['passed_attempts']==len(sheet('uninstall-regression'))
assert rem['by_case']['superseded']>=8 and rem['by_case']['reinstall']>=6 and len(sheet('uninstall-before-after'))==10
assert read(dest/'isolated-removal-hooks.json')['asserted']==44
clock=read(dest/'worker-clock-summary.json');assert clock['current_misclassifications']==0 and clock['release']==2100
runtime=read(dest/'runtime-validation.json')
assert runtime['source']==checks['source_digest'] and runtime['previous_manifest']=='530d321af619ecd26d4537d8a2ac49fab2d738ba5cbe41e13b7998c91c18ddfc'
assert sha(w.parent/'clean17/src/package/root/usr/lib/proxy-guard/worker.lua')!=sha(w/'src/package/root/usr/lib/proxy-guard/worker.lua')
files=[]
for p in 'build-verification build-verification.csv campaign-coverage.csv campaign-ledger.csv firmware-checks.csv isolated-removal-hooks.csv isolated-removal-hooks luci-unit.csv release-identity.csv release-source-comparison runtime-changes.csv runtime-validation source-changes.csv uninstall-before-after.csv uninstall-regression.csv uninstall-regression worker-clock-summary worker-clock-sweep.csv'.split():
 files.append(p if p.endswith('.csv')else p+'.json')
assert all((dest/n).is_file()and not (dest/n).is_symlink()for n in files)
solved=sheet('campaign-coverage')
assert all(r['initial_job'] and r['confirmed']in ('True','False')for r in solved)
network=w/'net-v17/network-results.txt'
assert 'PASS local network module tests' in network.read_text()
assert 'ERROR SUMMARY: 0 errors from 0 contexts' in network.read_text()
assert log(w/'logs','net-v17').count('PASS 60 client and path combinations')==3
incomplete=[]
for key,fw,rid in rem['unsuccessful']:
 c=e=None
 if rid:
  d=o/'runs'/rid;c=read(d/'manifest.json');e=d/'evidence/test.log'
 g,ix=key.split('/');r=read(o/'campaigns'/g/'progress.json')[int(ix)]
 omitted=dict(case=key,fw=fw,run=rid,rc=r['rc'],assertions_ok=bool(c and c.get('ok')),confirmed_shutdown=bool(c and c.get('powered_off')),result='incomplete' if c and c.get('ok')else 'not passed',evidence_sha256=sha(e)if e and e.is_file()else None)
 incomplete.append(omitted)
assert len(solved)<=572
counts=dict(scheduled=572,completed=len(solved),verified=sum(x['confirmed']=='True'for x in solved),overlap_with_other_counts_possible=True)
snap=dict(product='Proxy Guard',version='2.0.0',release=1,utc=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),full_validation='in progress',publication=False,compiler='GNU C17',development_tree_sha256=checks['source_digest'],repaired_tree_sha256='ea297dad184d0f503e647d9939d1715b3075edb64beb848d2eea49725b581a4a',release_sha256sums_sha256=manifest,source_archive_sha256=sha(release/'proxy-guard-source-2.0.0-r1.tar.gz'),signing_public_key_sha256=sha(release/'proxy-guard-local.pem'),verified_install_packages=10,test_environment=dict(physical_devices=0,firmware='OpenWrt, ImmortalWrt and iStoreOS 24/25 isolated virtual machines',x86_64='KVM',arm64='QEMU emulation'),vm_uninstall=rem,unverified_removal_attempts=incomplete,isolated_hooks=44,campaign=counts,network_sanitizers=dict(native_events=60,build_variants=3,local_module_log_sha256=sha(network)),old_runtime_identity_verified=runtime['native_files_unchanged'],runtime_coverage_credit_from_previous=0,provisional=True)
if not os.getenv('INTERIM'):
 assert not rem['missing'] and rem['passed_distinct']==30 and rem['passed_attempts']>=32 and not rem['in_progress']
snapshot={n:(dest/n).read_bytes()for n in files}
snapshot['summary.json']=(json.dumps(snap,indent=1)+'\n').encode()
assert all(not re.search(br'(?i)private key|Users/|/srv/|home/|192[.]168[.]|Authorization:|passwd|password[=:]|token[=:]',v)for v in snapshot.values())
summary={k:hashlib.sha256(v).hexdigest()for k,v in snapshot.items()}
snapshot['checksums.json']=(json.dumps(summary,sort_keys=True,indent=1)+'\n').encode()
if not os.getenv('INTERIM'):
 path=o/name;path.mkdir(mode=0o700)
 for k,v in snapshot.items():
  with (path/k).open('xb')as f:f.write(v)
 assert snapshot=={f.name:f.read_bytes()for f in path.iterdir()}
print('checked',len(snapshot),counts,'VM',rem['passed_attempts'],rem['passed_distinct'],rem['in_progress'],'exceptions',len(incomplete))
print(hashlib.sha256(snapshot['checksums.json']).hexdigest())
