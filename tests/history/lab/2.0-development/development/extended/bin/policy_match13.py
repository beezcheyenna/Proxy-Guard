if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o.name in ('v12','v14')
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

import statistics
trial=P(os.environ['PRIOR'])/'artifacts/v12'
path=P('package/root/usr/lib/proxy-guard/passwall-path-sync.uc')
h0=sha(P(os.environ['PRIOR'])/'build/src-v12'/path)
h1=sha(P(os.environ['PRIOR'])/'opt/pg13/test/passwall-path-sync.uc')
h2=sha(P(os.environ['PRIOR'])/'opt/pg13/test/paired.uc')
assert o.name=='v14'
ha=sha(P(os.environ['PRIOR'])/'opt/pg13/final'/path)
h3=sha(w/'src'/path)
scope=path.parent/'passwall-scope.uc'
s0=sha(P(os.environ['PRIOR'])/'build/src-v12'/scope)
s3=sha(w/'src'/scope)
assert s0!=s3 and s3==sha(P(os.environ['PRIOR'])/'opt/pg13/final'/scope)
assert len({h0,h1,h2,ha,h3})==5
assert sha(w/'build/src-v14'/path)==h3 and sha(w/'build/src-v14'/scope)==s3
stats=[]
controls=[]
def series(artifact,name,stages):
 tasks=read(artifact/'campaigns'/name/'progress.json')
 assert [t['args'][0]for t in tasks]==['ow24','ow25'] and all(t['state']=='passed'for t in tasks)
 for t in tasks:
  d=artifact/'runs'/t['ref'];m=read(d/'manifest.json')
  assert m['ok'] and m['stopped'] and m['powered_off'] and m['status']==0 and m['kvm']['enabled']
  assert m['tester_sha256']==sha(w/('opt/pg13/switch-ab.py' if name=='policyLast' else 'opt/pg13/switch-cross.py'if len(stages)>1 else 'opt/proto/switch-lab12.py'))
  if name!='policyCycle':assert m['isolated_module_sha256']==stages[-1]
  f=d/'evidence/switch-lab.json';v=read(f)
  assert len(v['results'])==v['epochs']==len(stages)*12 and len(v['checks'])==len(stages)*36
  for j,source in enumerate(stages):
   rows=[r for r in v['results']if r.get('source',source)==source]
   assert len(rows)==12 and all(r['post_off_samples']==6 and sorted(r['tables'])==['proxy_guard','proxy_guard_path']for r in rows)
   assert sorted(r['delay']for r in rows)==sorted([0,.02,.06,.12,.19,.32]*2)
   if len(stages)>1:
    assert all(r['candidate']==bool(j)==(r['cycle']%4 in (1,2)) for r in rows)
   errors=[x for r in rows for x in r['errors']]
   missing=sum('No such file or directory' in x for x in errors)
   if name=='policyLast':
    assert m['isolated_scope_sha256']==s3 and all(r['scope']==[s0,s3][j] for r in rows)
   if source in (h2,ha,h3):assert not missing and all('cannot read complete private scope' not in x for x in errors),(m['fw'],name,errors[:5])
   stats.append(dict(build=artifact.name,group=name,firmware=m['fw'],run=m['id'],reader=source,cycles=len(rows),clean_off_samples=sum(r['post_off_samples'] for r in rows),read_errors=missing,proof_sha256=sha(f)))
   if len(stages)>1:
    val=dict(build=artifact.name,group=name,firmware=m['fw'],run=m['id'],reader=source)
    for k in ('start_s','firewall_s','off_s'):
     times=[r[k]for r in rows]
     for title,fn in [('median',statistics.median),('mean',statistics.mean),('max',max)]:
      val[title+'_'+k]=round(fn(times),5)
    controls.append(val)
series(trial,'policyCycle',[h0])
series(trial,'policyVerify2',[h1])
series(trial,'policyMatch',[h0,h1])
series(trial,'policyBackoff',[h0,h2])
assert sum(v['read_errors']for v in stats if v['reader']==h0)>=2
series(trial,'policyLast',[h0,ha])
series(o,'policyCycle',[h3])
locks=read(trial/'results/private-read-lock.json')
assert len(locks)==7 and locks[0]['busy'] and not locks[1]['busy'] and all(row['source']==h2 for row in locks[1:])
assert len(stats)==18 and len(controls)==12
assert sum(v['cycles']for v in stats if v['reader']==h3)==24 and sum(v['clean_off_samples']for v in stats if v['reader']==h3)==144
recovery=[]
for task,d,m in campaign('repairScope'):
 assert m['ok'] and m['stopped'] and m['powered_off'] and m['status']==0 and m['kvm']['enabled']
 assert m['tester_sha256']==sha(w/'opt/pg13/repair-scope.py')
 f=d/'scope-recovery.json';v=read(f)
 assert v['off_samples']==6 and v['epochs']==4 and len(v['results'])==3
 assert [x['mode']for x in v['results']]==['missing','wrong_epoch','missing_shape']
 for row in v['results']:
  assert row['restored'] and 0<row['elapsed']<=75
  recovery.append(dict(firmware=m['fw'],run=m['id'],mode=row['mode'],restored=True,seconds=row['elapsed'],proof_sha256=sha(f)))
assert len(recovery)==6 and len({r['run']for r in recovery})==2 and {r['firmware']for r in recovery}=={'ow24','ow25'}
table('firmware-scope-recovery',recovery)
table('private-scope-validation',stats)
table('on-off-comparisons',controls)
print('tested',sum(v['cycles']for v in stats),'clean',sum(v['clean_off_samples']for v in stats))
for v in controls:print(v['group'],v['firmware'],v['reader'][:6],v['mean_off_s'],v['mean_firewall_s'])
