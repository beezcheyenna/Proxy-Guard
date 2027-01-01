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


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

assert w.name=='dispatch17' and sha(release/'SHA256SUMS')=='a0393ae0dfe907e3c959e04d2908de85ad4f0d40edc4dd4a3fda54f55d36692c'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')

inter=w.parent/'verified17';prior=inter/'artifacts/v14';k=prior/'results'
s=read(o/'gnu17-set.json');p=read(prior/'gnu17-set.json')
assert p['source_digest']=='b28b934d1fc9ee6907a03d6982c3df863ac42feac6f7117ebf7cf6318f764526'and s['source_digest']=='0ef47da21eb037bbbcc71212f7708d4d8083339d599af1dc3cd887ea329877df'
assert s['manifest_sha256']==sha(release/'SHA256SUMS')and p['manifest_sha256']==sha(prior/'gnu17-set/SHA256SUMS')
changed={f for f in p['files']if s['files'][f]!=p['files'][f]}
assert changed=={'package/root/usr/lib/proxy-guard/core.lua','tests/native016_test.lua'}and set(s['files'])==set(p['files'])
assert all(sha(w/'src'/n)==s['files'][n]and sha(inter/'src'/n)==p['files'][n] for n in s['files'])
w0=read(k/'runtime-validation.json')
w1=read(dest/'runtime-validation.json')
assert w0['previous_manifest']==w1['previous_manifest']
assert w0['previous_source']==w1['previous_source']
for v in [w0,w1]:assert v['package_hooks_unchanged']and not v['changed_hooks']and v['native_files_unchanged']==30
old=csvread(k/'build-verification.csv');now=csvread(dest/'build-verification.csv');assert len(now)==len(old)==10
for a,b in zip(old,now):
 for name in ['target','core_sha256','lua_module_sha256','ucode_module_sha256']:assert a[name]==b[name]
for cache in (inter/'artifacts/v14/unit').glob('*.log'):assert 'PASS' in cache.read_text()
rollback=read(k/'confirmation-summary.json');assert rollback['current']==60 and rollback['current_incorrect_confirmations']==0
for n in ('confirmation-summary.json','confirmation-tests.csv','confirmation-incomplete-fixtures.csv','runtime-validation.json','current-vm-jobs.csv','current-vm-jobs.json','current-vm-review.csv','cold-boot.csv','cold-capture.csv','cold-capture.json','isolated-removal-hooks.csv','isolated-removal-hooks.json','client-timing.csv','client-recovery.json','client-recovery-diagnostics.csv','local-tls-control.json','worker-clock-summary.json','local-tls-timing.csv','forwarding-rate.json','forwarding-rate.csv','forwarding.json'):
 f=dest/('intermediate-'+n)
 if not f.exists():f.write_bytes((k/n).read_bytes())
 assert sha(f)==sha(k/n)
trace=read(k/'cold-capture.json')
assert trace['runs']==6 and trace['matching_probe_payloads']==0 and trace['capture_drops']==0
assert read(k/'cold-capture.json')['source']==p['source_digest']
assert read(k/'current-vm-jobs.json')['source']==p['source_digest']
assert read(k/'client-recovery.json')['outstanding_modes']==0
assert read(k/'worker-clock-summary.json')['current_misclassifications']==0
save('intermediate-comparison',dict(intermediate_source=p['source_digest'],intermediate_sha256sums=p['manifest_sha256'],final_source=s['source_digest'],final_sha256sums=s['manifest_sha256'],files_changed=sorted(changed),identical_native_files=30,identical_package_hooks=True,unchanged_luci_and_translations=True,earlier_cold_boot_cases=12,earlier_instrumented_boot_count=6,prior_removal_and_reinstall=60,isolated_hook_checks=44,scope='Files named intermediate-* refer to the version before DNS dispatch was optimized. Byte match checked for the 30 native binaries, the hooks, LuCI files and every other unchanged source file. The release has separate packet, boot, client and performance checks.'))
print('verified source delta',sorted(changed))
