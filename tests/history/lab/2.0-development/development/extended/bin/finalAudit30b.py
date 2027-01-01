if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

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


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

assert w.name=='dispatch17' and sha(release/'SHA256SUMS')=='a0393ae0dfe907e3c959e04d2908de85ad4f0d40edc4dd4a3fda54f55d36692c'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')

import datetime
src=read(o/'gnu17-set.json')
assert src['source_digest']==src['snapshot_digest']=='0ef47da21eb037bbbcc71212f7708d4d8083339d599af1dc3cd887ea329877df'
assert sha(release/'SHA256SUMS')==src['manifest_sha256']=='a0393ae0dfe907e3c959e04d2908de85ad4f0d40edc4dd4a3fda54f55d36692c'
assert sha(release/'proxy-guard-source-2.0.0-r1.tar.gz')=='1d772cbc3b994afdaf9ef89b30dbd6ea6c24b49d918bef00cfb850612e2d6f4c'
assert not src['test_updates'] and len(src['files'])==387 and src['included_files']==378
obj=lambda f:read(dest/(f+'.json'))
build=obj('build-verification');current=obj('current-vm-jobs');stage=obj('intermediate-comparison')
assert build['source_digest']==current['source']==stage['final_source']==src['source_digest']
assert build['compiler_dialect']=='gnu17' and build['packages']==10 and build['abi_targets']==10 and build['signature_comparisons']==3760
deployed=sheet('builds');checks=sheet('build-verification')
assert {k['filename']for k in deployed}=={k['filename']for k in checks}
for z in deployed:
 assert z['sha256']==sha(release/z['filename'])
 assert z['reproducible']=='True' and z['native_ELF64']=='3' and z['system_loader']=='True'
 if z['format']=='APK':assert z['verify_signature']==z['reject_corruption']==z['reject_missing_key']=='True'
prior=obj('baseline-validation');clients=obj('current-clients')
assert current['cold_boot_cases']==6 and current['cold_arrivals']==0 and current['policy_targets']==10 and current['policy_assertions_per_target']==76
assert len(sheet('current-vm-review'))==len(clients['initial_interrupted_runs'])
assert all(r['successful_followup']and r['reason']!='requires individual review' for r in sheet('current-vm-review'))
assert clients['unique_modes']==9
packet=obj('forwarding');dns=obj('dns-and-ports');cold=obj('cold-capture')
assert packet['assertions']==174 and packet['reloads']==720 and packet['protected_UDP_arrived']==0
assert packet['allowed_UDP_sent']==packet['allowed_UDP_arrived']==468000 and packet['protected_UDP_sent']==234000
assert dns['tests']==1296 and dns['expected_open']==912 and dns['expected_closed']==384 and dns['unexpected_results']==0
assert cold['runs']==1 and cold['source']==src['source_digest'] and cold['identified_early_udp']>5000 and not cold['early_receiver_arrivals']and not cold['capture_drops']and not cold['matching_probe_payloads']
perf=obj('forwarding-rate')
assert perf['previous_source']==prior['preceding_source']and perf['release_source']==src['source_digest']
assert all(z['packets']==4644864 and not z['lost']for z in perf['accounting'])
est=[r['median_relative_change_pct']for r in perf['summary']if r['measure']=='all']
assert len(est)==4
firm=[]
for fw in ('ow24','ow25','im24','im25','is24','is25'):
 m=read(w/'vm/v14/prepared'/(fw+'-guard.json'));assert m['ok']and m['status']==0
 row=dict(id=fw,manifest=m['id'],hardware='x86_64 KVM',release_format='ipk' if fw.endswith('24')else'apk')
 for k in ['release','version','os','firmware','kernel']:
  if k in m and isinstance(m[k],str)and len(m[k])<100:row[k]=m[k]
 identity,=(o/'runs').glob(fw+'-cold_prepare-*/identity.txt')
 desc=re.search(r"^DISTRIB_DESCRIPTION='([^']+)'",identity.read_text(),re.M)
 assert desc and desc[1].split()[0]in ('ImmortalWrt','OpenWrt','iStoreOS')
 row['system']=desc[1];row['identity_sha256']=sha(identity)
 firm.append(row)
rpc=w/'src/package/root/usr/libexec/rpcd/proxy_guard'
schema=json.loads(re.search(r"print\('({[^\n]*?})'\)",rpc.read_text()).group(1))
acl=read(w/'src/package/root/usr/share/rpcd/acl.d/luci-app-proxy-guard.json')
access={k:next(iter(acl.values()))[k]['ubus']['proxy_guard']for k in ['read','write']}
assert len(schema)==17 and len(access['read'])==6 and len(access['write'])==11 and set(schema)==set(access['read']+access['write'])
save('rpc-interface',dict(read=access['read'],write=access['write'],schema=schema,sha256=sha(rpc)))
snapshot=dict(product='Proxy Guard',version='2.0.0',release=1,compiler='GNU C17',time_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),source_sha256=src['source_digest'],archive_sha256=src['archive_sha256'],manifest_sha256=src['manifest_sha256'],public_key_sha256=sha(release/'proxy-guard-local.pem'),local_delivery=True,published=False,hardware_tests=0,build=build,current_firmware=firm,current_release_jobs=current,client_coverage=clients,forwarding=packet,dns=dns,boot_capture=cold,paired_packet_rate_median_change_pct=[min(est),max(est)],performance_conditions=perf['scope'],prior_full_matrix=prior,intermediate=stage,limitations=['The 572-job matrix, 144 client modes, 414 browser cases, ARM emulation and six long sessions belong to the earlier source identified by SHA-256. The final builds were validated for affected paths.','The original HomeProxy stop failed in one guest. Its paired test passed in a new guest. A clocksource event is recorded for the first attempt. Its cause is unconfirmed.','The local delivery has not been published or installed on a production router. No Xray SOCKS UDP changes are included.'])
save('summary',snapshot)
files={}
for f in sorted(dest.iterdir()):
 if f.name=='checksums.json':continue
 assert f.is_file()and not f.is_symlink() and f.suffix in ['.json','.csv'] and re.fullmatch(r'[a-z0-9-]+\.(json|csv)',f.name)
 raw=f.read_bytes()
 assert len(raw)>3 and not any(s in raw for s in [b'PRIVATE KEY',_lab_os.fsencode(_lab_root + '/'),b'Users/',b'BEGIN OPENSSH',b'Authorization: Bearer'])
 if f.suffix=='.json':read(f)
 else:assert csvread(f),f.name
 files[f.name]=sha(f)
save('checksums',files)
print('PASS',len(files),'files plus checksums',sha(dest/'checksums.json'))
