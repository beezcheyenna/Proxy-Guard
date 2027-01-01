if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v12'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

reports=[]
mapping=read(dest/'rerun-findings.json')if (dest/'rerun-findings.json').is_file() else {}
for before,after in [('legacyBoot','lifecycleB'),('legacyClient','lifecycleC'),('dnsConfirm','dnsB')]:
 dns=before=='dnsConfirm'
 old=list(campaign(before,False));new=list(campaign(after))
 assert len(old)==len(new)==2
 for (r,d,m),(s,e,n) in zip(old,new,strict=True):
  assert r['passed']=='False' and not m['ok'] and m['stopped']
  assert all(r[a]==s[a] for a in ['firmware','test','parameters'])
  assert n['tester_sha256']==sha(w/'opt/proto'/('observe_dns12.py' if dns else 'bootlegacy12.py'))
  initial=(d/'test.log').read_text()
  if dns:
   assert 'AssertionError: let candidates = processes(profile.client), ports = sockets();' in initial
   msg='Observer expected the old socket call. Updated its hook for the filtered port list, retained all sampling and recovery checks.'
   log=(e/'test.log').read_text()
   rep,err=map(int,re.search('dns replies ([0-9]+) errors ([0-9]+)',log).groups())
   v=json.loads(next(l for l in log.splitlines() if 'rechecked' in l and '13500' in l))
   assert rep>100 and not err and v['issues']==v['saved']==v['rechecked']
  else:
   assert 'len(files)==102' in initial and 'AssertionError' in initial
   msg='Lifecycle harness expected 102 files. Added the rollback helper to its required 103 files and verified every installed hash.'
   v=read(e/'legacy-reinstall.json')
   assert v['files']==103 and v['sha256_verified'] and len(v['checks'])==2 and v['source_sha256']==sha(w/'src/tests/vm_boot_guard.py')
   apk=s['firmware']=='ow25'
   p,=[x for x in csvs('builds') if x['architecture']=='x86_64'and x['format']==('APK' if apk else 'IPK')]
   assert v['archive_sha256']==p['sha256'] and v['signed_apk']==apk and v['initial_config_checks']==12+int(apk)
  finding=dict(type='test precondition',finding=msg,comparisons=s['job'])
  assert mapping.setdefault(r['job'],finding)==finding
  reports.append(dict(before=r['job'],repeat=s['job'],firmware=s['firmware'],original_log_sha256=sha(d/'test.log'),new_tester_sha256=n['tester_sha256'],new_log_sha256=sha(e/'test.log'),verified=v))
save('lab-assertion-rechecks',reports)
save('rerun-findings',mapping)
print('matched',len(reports))
