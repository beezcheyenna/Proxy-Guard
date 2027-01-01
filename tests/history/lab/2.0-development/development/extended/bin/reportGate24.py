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
other=w.parent/'clean17'/'artifacts/v14'
old=other/'results'
assert w.name=='steady17'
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
assert stable(w/'src')==(387,'0c441a905c37f65376236119f035628ca7c42df8c662609c133a4d8203bce5c7')
assert stable(other.parents[1]/'src')==(387,'f7c9b5eabc13bda4e7b2d2d47d676d404af938dfd4dc2a1b12d2b302732df142')
assert stable(P(os.environ['PRIOR'])/'baseline/src')==(359,'ea297dad184d0f503e647d9939d1715b3075edb64beb848d2eea49725b581a4a')
assert build['version']=='2.0.0'and str(build['release'])=='1'
assert co['source']==build['source']['source_digest']=='0c441a905c37f65376236119f035628ca7c42df8c662609c133a4d8203bce5c7' and co['previous_source']=='f7c9b5eabc13bda4e7b2d2d47d676d404af938dfd4dc2a1b12d2b302732df142'
assert co['modified']==['usr/lib/proxy-guard/worker.lua']and co['native_files_unchanged']==30 and co['installed_files_each']==103 and co['packages']==10
assert co['changed_hooks']=={}and co['package_hooks_unchanged']
assert sha(other/'gnu17-set/SHA256SUMS')==co['previous_manifest']=='4bbbafc882c5e90b20ce3327df6d61f5a3353dc0746f895a1fac8e0e3f4bc0dd'
assert sha(release/'SHA256SUMS')==build['source']['manifest_sha256']==co['release_manifest']=='530d321af619ecd26d4537d8a2ac49fab2d738ba5cbe41e13b7998c91c18ddfc'
assert sha(release/'proxy-guard-local.pem')==build['public_key_sha256']=='62c7251e6bfb28d670ea9056690a3d1bc08de2178c02556bdf6e23dee5b10494'
assert sha(release/'proxy-guard-source-2.0.0-r1.tar.gz')==build['source']['archive_sha256']=='d898735ba698137839f2f63e416bc803f02a1fc0d6a98b2f644f5fc6cc80f663'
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
quick=summary('worker-clock-summary')
assert quick['current_misclassifications']==0 and quick['prior_misclassifications']==600
assert summary('expiry-with-service-summary')
component=csvs('component-results')
assert len(component)==8
install=csvs('firmware-installations')
assert len(install)==6 and len(set(q['system']for q in install))==6 and all(q['architecture']=='x86_64' and q['version']=='2.0.0' for q in install)
assert all(v['initial_enforcement']=='off' for v in install)
timings=summary('local-tls-control')
assert timings['normal_runs']==72 and timings['normal_failed']==0
net=summary('release-network-summary')
assert net['valgrind_errors']==net['descriptor_leaks']==0
stats=summary('endurance-status')
assert stats['firmware_required']==6 and stats['hours_each']==6
cases=csvs('campaign-coverage')
ledger=csvs('campaign-ledger')
assert len(set(x['initial_job']for x in cases))==len(cases)<=572
done={x['initial_job']:x for x in cases if x['confirmed']=='True'}
assert all(x['verified_manifest_sha256']for x in done.values())
camp=dict(planned=572,checked=len(cases),verified=len(done),unresolved=sorted(k['initial_job'] for k in cases if k['confirmed']!='True'),awaiting=572-len(cases),verified_after_retry=sum(row['first_pass']=='False' for row in done.values()),attempts=len(ledger),recorded_failed_attempts=sum(x['success']!='True'for x in ledger))
def nfile(label):return len(csvs(label))if (dest/(label+'.csv')).exists()else 0
metrics=dict(version='2.0.0',release=1,native_standard='GNU C17',verified_install_packages=len(packs),architectures=targets,
    time_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    development_tree_sha256=co['source'],repaired_tree_sha256=build['repaired_tree_sha256'],release_sha256sums_sha256=co['release_manifest'],
    signing_public_key_sha256=build['public_key_sha256'],source_archive_sha256=build['source']['archive_sha256'],
    source_changes=rr,firmware=[v['system'] for v in install],component_groups=len(component),portable_tests=140,worker_clock=quick,
    runtime_comparison=co,loopback=timings,local_network=net,
    test_environment=dict(x86_64='Linux KVM virtual machines on a VMware virtual host',aarch64='QEMU user mode and QEMU TCG system emulation',physical_devices=0,public_endpoints='Isolated DNS, TLS and proxy fixtures. No live external networks.'),
    installation='Install the one luci-app-proxy-guard IPK or APK matching your package format and architecture. LuCI and the native runtime are together. System library dependencies and the selected proxy client remain separate.',
    distribution='Local verification only. No public release has been created.',
    coverage_note='Counts are not additive. Repeated runs remain visible. A closed permit after a delay counts as a failed uninterrupted run even when the service recovered.',
    campaign=camp,client_modes=nfile('clients-verified'),browser_scenarios=nfile('browser-cases'),arm_installations=nfile('arm'),
    cold_boot=dict(cases=nfile('cold-boot')),endurance=stats,full_validation='in progress')
print('source and installations',len(install),len(packs),'campaign',len(done),'endurance',stats['runs'])
