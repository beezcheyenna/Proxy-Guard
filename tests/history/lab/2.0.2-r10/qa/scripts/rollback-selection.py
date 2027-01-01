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

from pathlib import Path as P
import csv,hashlib,json,shutil
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def lines(p):return [json.loads(r)for r in p.read_text().splitlines()]
def check(case):
 d=case.parent;info=json.loads(case.read_text());fw=info['fw'];stage=d.parts[1]
 assert info['variant']=='2.0.2-r10'
 for guest in [fw,'browser']:
  g=info[guest];args=g['command']
  assert g['exit']==0 and '-nodefaults' in args and args[args.index('-nic')+1]=='none'
  assert args.count('-netdev')==1 and ('addr.type=unix,addr.path=' + _lab_root + '/projects/2.0.2-r10/')+stage+'/vm/staging/' in args[args.index('-netdev')+1]
 assert 'Version: 2.0.2-10' in (d/fw/'install.txt').read_text()
 assert 'luci-app-proxy-guard_2.0.2-10_x86_64.ipk: OK' in (d/fw/'clean.txt').read_text()
 base=d/'browser/evidence'
 log=lines(base/'ui.jsonl');events={v['id']:v['value']for v in log if 'value'in v}
 if stage=='delay':
  print(stage,fw,info['result'],'diagnostic only');return
 assert info['verified'] and info['result']=='executed'
 assert events['complete'] and events['settled-guard']=='monitor'
 assert not [x for x in log if x.get('result')=='review' or x['id'].startswith(('exception','error.','miss-'))]
 assert events['credential-ready-restored'] and events['service-restored']=={'enabled':True,'mode':'monitor','api':True}
 for w in [390,1440]:
  assert events['uuid-copy-enabled-'+str(w)] and events['uuid-copy-actual-'+str(w)]
  if stage=='latency':
   assert events['capture-latency-ms']==2850
   for prefix in ['live-before-','live-after-','restore-shot-']:assert events[prefix+str(w)]
  elif w==1440:continue
  else:assert events['restoring-on-mobile']
  snap=base/(fw+'-rollback-'+str(w)+'.png')
  assert snap.exists()
  geo=events['geometry.'+snap.stem]
  assert geo['vw']==w and geo['overflow']==0
  if (w==390 and stage=='restore') or (w==1440 and stage=='latency'):
   chosen[fw,w]=snap
 print(stage,fw,'complete')
chosen={}
for stage in ['restore','delay','latency']:
 cases=sorted(P('evidence',stage,'runs').glob('*/case.json'))
 assert len(cases)==2
 for case in cases:check(case)
assert len(chosen)==4
e=P('evidence/missed');e.mkdir(exist_ok=True)
with open('checks/rollback-captures.tsv','w')as f:
 t=csv.writer(f,delimiter='\t',lineterminator='\n')
 t.writerow(['system','width','capture','sha256','original_path'])
 for (fw,w),snap in sorted(chosen.items()):
  target=P('output/playwright/active',fw,snap.name)
  if target.exists() and sha(target)!=sha(snap):
   assert not (e/target.name).exists()
   target.rename(e/target.name)
  if not target.exists():shutil.copy2(snap,target)
  assert sha(target)==sha(snap)
  t.writerow([fw,w,snap.parts[1],sha(snap),snap])

