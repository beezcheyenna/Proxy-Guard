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

rows=[];first=[]
for parent in ['runs','x86-reduced']:
 for p in sorted((o/parent).glob('*/manifest.json')):
  m=read(p)
  if m.get('test')not in ('client_pair','client_guard'):continue
  assert m.get('stopped')and m.get('powered_off')and m['status']==0,m['id']
  if not m['ok']:first.append(m['id']);continue
  finished(m);assert m['test_rc']==0
  guest=m['id'];c=m['command']
  cpus=int(c[c.index('-smp')+1]);mem=int(c[c.index('-m')+1])
  fw=m['fw'];client=m['combo'];e=p.parent/'evidence'
  assert not (e/'low-guest-samples.log').exists() and not(e/'low-guest-errors.log').exists()
  pair=m['test']=='client_pair'
  if pair:
   summary=read(e/'native-client-pair-result.json')
   assert summary['ok']and summary['native_script_sha256']==sha(w/'src/tests/native_client_guard.py')
   for name,state in summary['modes'].items():
    assert state['ok']and state['exit']==0 and not state['timed_out']and state['test_processes_drained']
  for mode in (('public','web')if pair else [m['mode']]):
   d=e/'client-pair'/mode if pair else e
   f=d/('integration.json' if pair else 'pg-integration-result.json')
   a=read(f);log=d/('guest.log'if pair else'test.log')
   assert a['ok']and a['case']==client and len(a['checks'])>=33 and 'PASS COMPLETE_REAL_CLIENT_INTEGRATION '+client in log.read_text()
   h=d/'pg-native-status-history.jsonl';status=[json.loads(i)for i in h.read_text().splitlines()]
   g=max(r['observed_monotonic']-l['observed_monotonic']for l,r in zip(status,status[1:]))
   rows.append(dict(firmware=fw,run=guest,mode=mode,client=client,vcpu=cpus,memory_MiB=mem,assertions=len(a['checks']),passed=True,seconds=a['seconds'],max_status_gap_s=round(g,3),instrumented=False,test_sha256=sha(w/'src/tests/native_client_guard.py'),result_sha256=sha(f),log_sha256=sha(log)))
expect={('im24','ocr','public'),('is24','nkr','public'),('ow25','p2s','web')}|{(fw,client,mode)for fw,client in [('ow24','pwsr'),('im25','p2s'),('im24','hpt')]for mode in ['public','web']}
assert {(r['firmware'],r['client'],r['mode'])for r in rows}==expect and len(rows)==9
assert any(r['firmware']=='ow25' and r['vcpu']==1 and r['memory_MiB']==256 for r in rows)
table('current-clients',rows)
save('current-clients',dict(unique_modes=len(rows),original_assertions=sum(r['assertions']for r in rows),initial_interrupted_runs=first,covered_original_failures=True,sampler_enabled=False,clients=dict(ocr='OpenClash',pwsr='PassWall',p2s='PassWall2',nkr='Nikki',hpt='HomeProxy'),scope='Selected current client checks. One additional cold-start path uses PassWall and Xray. Nine checks overlap the campaign totals except for the two direct timing controls.'))
print(len(rows),sum(r['assertions']for r in rows),len(first))
