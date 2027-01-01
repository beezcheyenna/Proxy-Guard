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



partial=bool(os.getenv('INTERIM'));early=w.parent/'other17';suite='tests/native_package_replacement.py'
names=('im24','im25','ow24','ow25','is24','is25')
controls=[];prior=[];tests=[];unresolved=[]
def verify(mf,m):
 d=mf.parent
 assert m['id']==d.name and m['fw'] in names and m['stopped']and m['powered_off']and not m['status']and m['kvm']['enabled']
 assert m['command'][m['command'].index('-nic')+1]=='none'
 return d
def package(base,fw):
 t,=(base/'artifacts/v14/gnu17-set').glob('*_x86_64.'+('apk'if fw.endswith('25')else'ipk'))
 return sha(t)
def details(path):
 return [json.loads(t[7:])for t in path.read_text().splitlines()if t.startswith('RECORD ')]
prev=w.parent/'clean17'
assert sha(prev/'src'/suite)==sha(w/'src'/suite)
for mf in sorted((prev/'artifacts/v14/busy-control').glob('*/manifest.json')):
 m=read(mf);d=verify(mf,m)
 assert m['ok']and m['package']==package(early,m['fw']) and m['tester_sha256']==sha(w/'src'/suite)
 assert m['test_rc']==1 and 'pre-upgrade: exited with error 1'in log(d,'installer')and '插件正在执行其他操作'in log(d,'system')
 assert m['controller_sha256']==sha(prev/'bin/busyControl23.py')
 controls.append(dict(firmware=m['fw'],run=m['id'],package=m['package'],worker_contention=True,pre_upgrade_exit=1,manifest_sha256=sha(mf),installer_sha256=sha(d/'installer.log'),test_sha256=m['tester_sha256']))
assert len(controls)==3 and {x['firmware']for x in controls}=={'im25','ow25','is25'}
table('preinstall-lock-controls',controls)
for kind in ('pending-reinstall','pending-remove'):
 for mf in sorted((o/kind).glob('*/manifest.json')):
  m=read(mf)
  if partial and not m.get('stopped'):continue
  fw=m['fw'];mode=m['held'];d=mf.parent
  if not m.get('ok')or not m.get('powered_off')or m.get('status')!=0:
   unresolved.append([kind,fw,mode,m['index'],d.name,m['start']]);continue
  d=verify(mf,m);stage=w/'vm/base'/('driver-'+fw[-2:]+'-v14.raw')
  assert sha(stage)==m['current_media'] and any(str(stage)in a for a in m['command'])
  t=log(d,'result');system=log(d,'system')
  rec,=details(d/'result.log')
  assert not m['test_rc']and m['record']==rec and rec['package']==package(w,fw) and not rec['rc']
  assert rec['matches']and rec['candidate_retained']==(mode=='committed') and rec['baseline_restored']==(mode!='committed')
  if kind=='pending-reinstall':
   assert m['controller_sha256']==sha(w/'bin/trialInstall16.py') and m['tester_sha256']==sha(w/'src'/suite)
   assert rec['phase']==mode and 'PASS force-reinstall respects' in t
   a=log(d,'installer')
   assert 'pre-upgrade: exited with error 1'not in a and len(a)>8
   if mode=='busy':
    assert 'PASS busy pre-upgrade retains' in t and '插件正在执行其他操作'in system
    assert m['fw'].endswith('25')
  else:
   assert m['controller_sha256']==sha(w/'bin/trialRemove16.py') and m['tester_sha256']==sha(w/'opt/proto/trialRemove16.py')
   assert rec['held']==mode and rec['removed'] and rec['prior_files']['proxy_guard'] and not rec['reinstall_rc']and rec['confirmed_saved'] and not rec['pending']
  tests.append(dict(operation=kind,firmware=fw,mode=mode,index=m['index'],run=d.name,start=m['start'],matches=True,baseline_restored=rec['baseline_restored'],candidate_retained=rec['candidate_retained'],installer_exit=rec['rc'],contention_logged='插件正在执行其他操作'in system,package_sha256=rec['package'],manifest_sha256=sha(mf),output_sha256=sha(d/'result.log'),tester_sha256=m['tester_sha256']))
missing=[];other=[]
for k,fw,mode,ix,run,when in unresolved:
 repeat=[x['run']for x in tests if x['firmware']==fw and x['mode']==mode and k==x['operation']and x['start']>when]
 other.append(dict(firmware=fw,mode=mode,operation=k,trial=ix,run=run,repeat=' '.join(repeat)))
 if not repeat:missing.append(run)
if other:table('transaction-rechecks',other)
for x in tests:
 if x['mode']=='busy':prior.append(x)
if tests:table('transaction-checks',tests)
print('verified',len(tests),'busy',len(prior),'previous errors',len(controls),'unverified',missing)
if not partial:
 assert not missing and len(set((x['firmware'],x['index'])for x in prior))>=9
 assert all(sum(x['firmware']==fw for x in prior)>=3 for fw in ('ow25','is25','im25'))
 expected=set(itertools.product(('pending-reinstall','pending-remove'),names,('natural','hold','unreadable','rollback','committed')))
 assert {(x['operation'],x['firmware'],x['mode'])for x in tests if x['mode']!='busy'}==expected
 save('transaction-summary',dict(standard_cases=len(expected),earlier_busy_errors=len(controls),intentional_busy_passes=len(prior),verified_attempts=len(tests),additional_failed_attempts=len(unresolved),unresolved=missing))
