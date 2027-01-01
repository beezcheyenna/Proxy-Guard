if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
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

import itertools
modes=['continuity','missing','busy','revoked','policy']
observed=set()
results=[]
for r,e,m in campaign('critical'):
 fw,test=r['firmware'],r['test'];role=test;preserved=None;checks=None
 assert m['ok'] and m['status']==0 and m['kvm']['enabled']
 if test=='fast_heartbeat_snapshot':
  p=e/'fast-heartbeat-snapshot.json';v=read(p);client,mode=r['parameters'].split()
  assert client=='pwx' and mode in modes and v['ok'] and v['mode']==mode and m['mode']==mode
  role=mode
  assert v['expected']==('retained' if mode=='continuity'else'blocked')
  assert len(v['checks'])>0
  checks=len(v['checks']);preserved=v['expected']=='retained'
 elif test=='diagnostics_save_continuity':
  p=e/'diagnostic-save-result.json';v=read(p)
  assert v['ok'] and v['verify_exit_change'] and v['expect']=='retained' and not v['save_only_permission_reset']
  assert v['save_only_raw_changed'] and v['save_only_mid_wire']==v['save_only_after_wire']==v['timeout_wire']==4
  assert v['pending_save_evidence'] in ('controlled_busy','natural_cancelled')
  assert v['pending_old_proof']<v['pending_uncommitted_probe']
  assert v['confirmed_wrong_wire']==0
  assert v.get('changed_exit_old_wire',0)==0
  checks=len(v['checks']);preserved=True
 else:
  assert test=='engine_fault'
  p=e/'missing-observer.json';v=read(p)
  assert v['revoked']is True and v['echoes']==[False]*4
  checks=5;preserved=False
 key=(fw,role)
 assert key not in observed
 observed.add(key)
 results.append(dict(job=r['job'],firmware=fw,test=test,mode=role,retained_when_safe=preserved,assertions=checks,proof_sha256=sha(p)))
assert len(results)==14 and observed==set(itertools.product(('ow24','ow25'),modes+['diagnostics_save_continuity','engine_fault']))
table('continuity-verified',results)
print('validated',len(results),'continuity and failure controls')
