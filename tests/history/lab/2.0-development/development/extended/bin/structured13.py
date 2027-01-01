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

import collections
groups=collections.defaultdict(list)
checked=results=0;records=[];rejected=[]
for r in csvs("cases"):
 if r['passed']!='True':
  if r['exit']=='0':
   assert r['job']=='dnsConfirm/000' and r['disposition']=='invalid result with zero exit'
   assert sha(o/'runs'/r['run']/'evidence/test.log')=='bb60554246783b24287e80f93cf17d4228fdf4fee1d1db24b902cafeb4f9f0bd'
   rejected.append(r['job'])
  continue
 bucket='stability' if r['test'].startswith('safe-') else 'runs'
 d=o/bucket/r['run']/'evidence'
 if not d.is_dir():continue
 for f in d.rglob('*.json'):
  if f.stat().st_size>4000000:continue
  try:x=read(f)
  except (ValueError,UnicodeError):continue
  checked+=1
  if not isinstance(x,dict):continue
  if 'ok'in x or 'passed'in x or 'cleanup_error'in x:results+=1
  if x.get('ok') is False or x.get('passed') is False or x.get('cleanup_error'):
   if f.name=='progress.json':
    final=read(f.with_name('complete.json'))
    assert final['ok'] is True and final.get('checks') and not final.get('cleanup_error') and x['checks']==final['checks'][:len(x['checks'])],r['job']
    why='interim result superseded by matching successful completion'
   elif f.name=='guard-preflight.json':
    assert r['test']=='discovery' and any(i['code']=='interfaces' and 'missing-lab999'in i.get('detail','') for i in x['checks'])
    assert 'PASS guard preflight rejects a missing ingress interface'in (d/'test.log').read_text()
    why='deliberately nonexistent ingress device'
   elif f.name=='setup-result.json' and r['job']=='lostBoot/001':
    initial=json.loads(read(d/'pg-runtime71.json')['setup-result.json'])
    assert initial['ok'] and initial['id']!=x['id'] and initial['at']<x['at'] and x['phase']=='conflict' and x['reason']=='configuration_changed'
    assert read(d/'pg-integration-result.json')['ok'] and read(d/'boot-compat.json')['off']['enforcement']=='off'
    proof=[q for q,z,m in campaign('externalOff') if read(z/'native-setup.json')['ok'] and len(read(z/'native-setup.json')['checks'])==4]
    assert len(proof)==2
    why='two successive external commits conflict after earlier confirmation. Latest off verified by externalOff/000 and /001'
   elif f.name=='setup-result.json' and r['job'].startswith('reboots/'):
    assert x['phase']=='rolled_back' and x['reason']=={'checkpoint_awaiting_user':'restart_before_confirmation','checkpoint_interrupted_rollback':'user_cancelled','checkpoint_unreadable_journal':'transaction_state_invalid'}[r['test']]
    why='expected rollback during recovery'
   else:raise AssertionError((r['job'],f.relative_to(d)))
   groups[(f.name,str(x.get('phase',''))[:35],str(x.get('reason',''))[:51])].append(r['job'])
   records.append(dict(job=r['job'],result=f.name,sha256=sha(f),observed=why))
print('checked',checked,'result like',results)
for name,observed in groups.items():print(name,len(observed),' '.join(observed[:4]))
assert rejected==['dnsConfirm/000'],rejected
save('structured-audit',dict(json_read=checked,result_objects=results,rejected_zero_exit=rejected,reviewed=records))
