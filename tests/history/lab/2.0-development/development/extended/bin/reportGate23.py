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


import datetime,time
other=w.parent/'other17'/'artifacts/v14'
old=other/'results'
assert w.name=='clean17'
def summary(name,d=dest):return read(d/(name+'.json'))
def csvs(name,d=dest):
 with (d/(name+'.csv')).open(encoding='utf-8-sig')as fh:return list(csv.DictReader(fh))
def digest(data):return hashlib.sha256(data).hexdigest()
def stable(directory):
 records=[]
 for f in directory.rglob('*'):
  assert not f.is_symlink()
  if f.is_file():records.append((str(f.relative_to(directory)),sha(f)))
 return len(records),digest(''.join(x+y for x,y in sorted(records)).encode())
build=summary('build-validation');co=summary('runtime-validation')
assert stable(w/'src')==(387,'f7c9b5eabc13bda4e7b2d2d47d676d404af938dfd4dc2a1b12d2b302732df142')
assert stable(other.parents[1]/'src')==(387,'78e5fa0f437cb30ca1157b871c93ac2838d6ecb0138567ffa781e4760ea71668')
assert stable(P(os.environ['PRIOR'])/'baseline/src')==(359,'ea297dad184d0f503e647d9939d1715b3075edb64beb848d2eea49725b581a4a')
assert build['version']=='2.0.0'and str(build['release'])=='1'
assert co['source']==build['source']['source_digest']=='f7c9b5eabc13bda4e7b2d2d47d676d404af938dfd4dc2a1b12d2b302732df142' and co['previous_source']=='78e5fa0f437cb30ca1157b871c93ac2838d6ecb0138567ffa781e4760ea71668'
assert co['modified']==[]and co['native_files_unchanged']==30 and co['installed_files_each']==103 and co['packages']==10
assert co['changed_hooks']=={'apk':['pre-install','pre-upgrade'],'ipk':['preinst']}
assert sha(other/'gnu17-set/SHA256SUMS')==co['previous_manifest']=='76a5d702ce3ca3687e0a4485ce3c30ed65f9f444dfd848024731bc561fa665a7'
assert sha(release/'SHA256SUMS')==build['source']['manifest_sha256']==co['release_manifest']=='4bbbafc882c5e90b20ce3327df6d61f5a3353dc0746f895a1fac8e0e3f4bc0dd'
assert sha(release/'proxy-guard-local.pem')==build['public_key_sha256']=='62c7251e6bfb28d670ea9056690a3d1bc08de2178c02556bdf6e23dee5b10494'
assert sha(release/'proxy-guard-source-2.0.0-r1.tar.gz')==build['source']['archive_sha256']=='39944b49f90de7867c937eb370eb708757ad6990d2ca3c0fd70d545fafb25fa5'
expected={r.split('  ')[1]:r.split('  ')[0] for r in (release/'SHA256SUMS').read_text().splitlines()}
assert set(p.name for p in release.iterdir())==set(expected)|{'SHA256SUMS'}and len(expected)==12
assert all(sha(release/k)==val and not (release/k).is_symlink()for k,val in expected.items())
targets='x86_64 aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76'.split()
packs=csvs('builds')
assert len(packs)==10 and {(x['architecture'],x['format'])for x in packs}==set(itertools.product(targets,['IPK','APK']))
for x in packs:
 assert x['native_ELF64']=='3'and x['sha256']==expected[x['filename']]
 assert all(x[k]=='True'for k in ('system_loader','TLS','SOCKS5h','UDP','reproducible'))
 if x['format']=='APK':assert x['verify_signature']==x['reject_corruption']==x['reject_missing_key']=='True'
assert build['source']['included_files']==378
assert summary('target-lua-summary')['passed']==140
rr=summary('release-source-history')['comparisons'][0]
assert rr['sha256']==build['repaired_tree_sha256']and rr['files']==359 and rr['changes']==dict(modified=74,added=29,removed=1)
tr=summary('transaction-summary')
assert tr['standard_cases']==60 and tr['intentional_busy_passes']>=9 and tr['earlier_busy_errors']==3 and not tr['unresolved']
extras=summary('additional-release-tests');memory=summary('small-memory-summary')
assert extras['confirmed_lifecycle_guests']==4 and extras['interface_cycles']==20 and extras['precision_total_worker_mismatches']==0 and extras['set_guests']==6
assert memory['unique_modes']==8 and memory['failed_attempts']==memory['covered_by_fresh_run']
assert summary('arm-protected-summary')['guests']==8
dns=summary('dns-summary',old)
assert dns['failed_owner_checks']==dns['dns_errors']==0 and dns['samples']==162000 and dns['same_workload_repeats']==4
assert summary('service-gap-review',old)['verified_conditions']==27
assert summary('heartbeat-boundary-scope',old)['installed_resets_per_guest']==0
assert summary('expiry-with-service-summary')['cases']==60
details=summary('homeproxy-flow-control-summary')
assert details['all_restarted']and details['tests']>=48
paired=summary('paired-clock-summary')
assert paired['attempts']>=4
assert summary('release-network-summary')['valgrind_errors']==summary('release-network-summary')['descriptor_leaks']==0
metrics=dict(version='2.0.0',packaging_revision=1,native_standard='GNU C17',target_abis=targets,primary_artifacts=len(packs),source_archive_sha256=build['source']['archive_sha256'],release_sha256sums_sha256=co['release_manifest'],signing_public_key_sha256=build['public_key_sha256'],repaired_tree_sha256=build['repaired_tree_sha256'],development_tree_sha256=co['source'],source_diff=rr,runtime_equivalence=co,transactions=tr,direct_supplementary=extras,small_memory=memory,listener_pressure=dns,independent_sampling=paired,build_scope='Each IPK or APK includes LuCI and its native runtime. Standard system libraries and configured proxy clients are separate dependencies.',test_scope='KVM guests for x86 and emulated AArch64 guests for ARM. No physical router results. Direct tests use the final packages. The larger runtime suite used an earlier installer with identical installed payloads. Runs are counted by suite and can overlap.')
print('Revalidated source, release hashes, 10 packages and targeted controls')
