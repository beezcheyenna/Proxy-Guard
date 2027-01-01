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

assert w.name=='verified17' and sha(release/'SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')

old=w.parent/'deliver17';prev=old/'artifacts/v14';d=prev/'results'
coverage=csvread(d/'campaign-coverage.csv');pairs=csvread(d/'clients-verified.csv');web=csvread(d/'browser-cases.csv');arm=csvread(d/'arm.csv');long=csvread(d/'extended.csv')
meta=read(dest/'runtime-validation.json')
assert sha(prev/'gnu17-set/SHA256SUMS')==meta['previous_manifest']=='c927a3508c2bc09f46a2ea1326c8d0399188ee6d4e2d22fa07859cc937759fe5'
assert meta['release_manifest']==sha(release/'SHA256SUMS')
assert meta['previous_source']=='f16378341bea073ebf349af41185bfe6b3557cfe25d6a9cdab38600e605bce31' and meta['source']=='b28b934d1fc9ee6907a03d6982c3df863ac42feac6f7117ebf7cf6318f764526'
assert meta['native_files_unchanged']==30 and meta['installed_files_each']==103 and meta['package_hooks_unchanged'] and not meta['changed_hooks']
src=read(o/'gnu17-set.json')['files'];prior=read(prev/'gnu17-set.json')['files']
assert len(src)==len(prior)==387 and set(src)==set(prior)
changed=sorted(n for n in src if sha(old/'src'/n)!=sha(w/'src'/n))
assert changed==['package/root/usr/lib/proxy-guard/core.lua','package/root/usr/lib/proxy-guard/passwall-path.lua','tests/native016_test.lua']
assert all(sha(old/'src'/n)==prior[n]and sha(w/'src'/n)==src[n]for n in src)
assert len(coverage)==len(set(i['initial_job'] for i in coverage))==572 and all(i['confirmed']=='True' for i in coverage)
assert len(pairs)==len(set((i['firmware'],i['client'],i['mode'])for i in pairs))==144 and all(i['passed']=='True' for i in pairs)
assert len(web)==414 and all(i['passed']=='True' for i in web)
assert len(arm)==8 and all(all(i[k]=='True'for k in ('installed','kernel_permits','rebooted','uninstalled'))for i in arm)
assert len(long)==len({i['firmware']for i in long})==6 and all(int(i['duration_s'])==21600 and int(i['timeouts'])==int(i['process_changes'])==0 for i in long)
assert len(read(d/'verified-extended.json'))==6
assert not any(i['config_preserved']!='True' or i['restored']!='True' for i in long)
keep=['campaign-coverage.csv','clients-verified.csv','clients-verified.json','browser-summary.json','browser-cases.csv','arm.csv','arm-network.csv','arm-compact.csv','arm-reduced.csv','arm-protected-summary.json','extended.csv','extended-capture.csv','extended-telemetry.csv','endurance-status.json','endurance-attempts.csv','sustained-clock-scope.json','sustained-clock-observations.csv','clock-control-summary.json','clock-control.csv','small-memory-client-tests.csv','small-memory-summary.json']
for n in keep:
 f=dest/('prior-'+n)
 if not f.exists():f.write_bytes((d/n).read_bytes())
 assert sha(f)==sha(d/n)
prior_report=dict(preceding_source=meta['previous_source'],preceding_manifest=meta['previous_manifest'],final_source=meta['source'],final_manifest=meta['release_manifest'],changed=changed,matching_native_files=30,unchanged_installation_scripts=True,confirmed_prior_jobs=len(coverage),prior_jobs_passed_first_attempt=sum(i['first_pass']=='True' for i in coverage),prior_client_modes=len(pairs),prior_browser_cases=len(web),prior_emulated_arm_combinations=len(arm),prior_duration_hours=sum(int(i['duration_s'])for i in long)/3600,prior_requests=sum(int(i['requests'])for i in long),prior_timeouts=sum(int(i['timeouts'])for i in long),previous_extended_process_changes=sum(int(i['process_changes'])for i in long),scope='Evidence from preceding tree, identified separately by SHA-256. The six-hour sessions, browser matrix and complete suite describe that tree. New runtime validation and targeted policy, boot, packet and client results are separate. No physical hardware runs.')
save('baseline-validation',prior_report)
print('prior jobs, client checks, UI, ARM emulation and hours',len(coverage),len(pairs),len(web),len(arm),prior_report['prior_duration_hours'])
