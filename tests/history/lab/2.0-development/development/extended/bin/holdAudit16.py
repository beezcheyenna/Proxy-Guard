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

baseline=P(os.environ['SOLID'])
cases=[];early=[]
for mf in sorted((o/'role-closure').glob('*/manifest.json')):
 m=read(mf);d=mf.parent
 if os.getenv('INTERIM')and not m.get('stopped'):continue
 assert m['id']==d.name and m['stopped'] and m['powered_off']and m['status']==0
 assert m['kvm']['enabled'] and m['command'][m['command'].index('-nic')+1]=='none'
 assert not m['arm'] and m['fw'] in ('ow24','im24','is24') and m['side']in('before','after')
 fw=m['fw'];action=m['action'];new=m['side']=='after'
 source=w if new else baseline
 ipk,=(source/'artifacts/v14/gnu17-set').glob('*x86_64.ipk')
 fp=source/'vm/base/driver-24-v14.raw'
 f=source/'vm/v14/prepared'/(fw+'-guard.qcow2')
 assert sha(ipk)==m['ipk']==sha(source/'build/media-24-v14'/ipk.name)
 assert sha(fp)==m['image_sha256'] and any(str(fp)in v for v in m['command'])
 assert sha(f)==m['base_sha256']==read(f.with_suffix('.json'))['sha256']
 assert sha(source/'src/package/src/runtime.c')==sha(w/'src/package/src/runtime.c')
 trial=d/'trial.log'
 body=trial.read_text()
 if m['trial']=='1':
  assert action=='reinstall' and not m['ok'] and m['fw']=='ow24'and m['test_rc']==1 and m['delay']=='4'
  assert sha(mf)==('9d693884b81f4a041b20967c3a12671abd178c39277eb5f373567cbd7399a728' if new else '62dcdce1967c421ae930e8fc3ac4af577f92d3f6762251632b90334ac76557d8')
  assert sha(trial)=='23f55c419ce7d00c1ad7de49df622c514d43dfd13908f7ccce7c89633dcf4cd6' and 'assert proc.poll() is None'in body
  assert m['controller']==sha(w/'bin/holdRun15.py')and m['probe']==sha(w/'opt/proto/package-hold15.py')
  early.append(dict(guest=m['id'],version=m['side'],manifest_sha256=sha(mf),log_sha256=sha(trial),reason='The first fixture let the reader exit before confirming a held module read. Neither trial entered the comparison.'))
  continue
 assert m['trial']=='2' and m['ok']and m['test_rc']==0 and m['delay']=='4'
 assert m['controller']==sha(w/'bin/holdRunB15.py')and m['probe']==sha(w/'opt/proto/package-holdB15.py')
 assert 'PASS final package state' in body
 r,=[json.loads(x[7:]) for x in body.splitlines() if x.startswith('RECORD ')]
 assert r==m['record'] and r['action']==action and action in ('reinstall','remove')
 assert r['package']==sha(ipk) and r['original_source_restored']and r['install_rc']==0 and r['marker_ms']>=0
 assert r['still_installing'] and r['completion_ms']>=r['marker_ms']+r['hold_ms']
 if new:
  assert r['hold_ms']>=4000 and r['role_rc']==0 and not r['role_message']
  assert not r['role_load_error'] and not r['manifest_lost_before_release']
  assert r['completion_ms']>=r['role_returned_ms']
 else:
  assert r['manifest_lost_before_release'] and r['role_rc']==1 and r['role_load_error'] and r['role_message']
  assert "Proxy Guard supervisor:"in body and ("not found:"in body or 'No such file or directory'in body)
 assert not re.search(r'segfault|uncaught exception|general protection fault|unhandled.*fault|invoked oom-killer|kernel panic|stack traceback:',log(d,'system'),re.I)
 cases.append(dict(guest=m['id'],firmware=fw,condition=m['side'],action=action,operation_return=r['install_rc'],prior_role_exit=r['role_rc'],load_error=r['role_load_error'],removed_early=r['manifest_lost_before_release'],held_ms=r['hold_ms'],duration_ms=r['completion_ms'],previous_role_done_ms=r['role_returned_ms'],state_verified=True,sha256=m['ipk'],image_sha256=m['image_sha256'],trial_sha256=sha(trial),manifest_sha256=sha(mf),system_sha256=sha(d/'system.log')))
 print('verified',fw,action,m['side'],r['hold_ms'],r['role_rc'])
if os.getenv('INTERIM'):sys.exit(0)
assert len(early)==0 and len(cases)==12 and len({(v['firmware'],v['action'],v['condition'])for v in cases})==12
assert len({v['sha256']for v in cases})==2
for t in early:
 row,=[c for c in cases if c['firmware']=='ow24' and c['action']=='reinstall' and c['condition']==t['version']]
 t['corrected']=row['guest']
table('service-exit-checks',cases)
save('service-exit-review',dict(initial_trials=early,isolated=True,controlled_hold_s=4,method='A real supervisor reads its original module with a controlled delay. The file was restored before the real package operation. Each trial used a fresh overlay.',old_code_unlinked_early=6,updated_code_unlinked_early=0,old_load_failures=6,updated_load_failures=0,installer_failures=0,tests=len(cases),test_sha256=sha(w/'opt/proto/package-holdB15.py'),controller_sha256=sha(w/'bin/holdRunB15.py')))
