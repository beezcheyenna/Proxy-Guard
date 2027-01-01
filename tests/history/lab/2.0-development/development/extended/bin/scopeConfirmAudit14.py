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

lab=read(o/'campaigns/scopeUI/progress.json')
assert {v['args'][0]for v in lab}=={'ow24','ow25','im24','im25','is24','is25'} and len(lab)==6
rows=[]
for v in lab:
 assert v['state']=='passed' and v['rc']==0
 d=o/'runs'/v['ref']
 m=read(d/'manifest.json');a=d/'evidence/native-scope'
 assert m['id']==v['ref'] and m['fw']==v['args'][0]and m['powered_off'] and m['stopped'] and m['kvm']['enabled'] and m['ok']
 assert m['tester_sha256']==sha(w/'opt/proto/scopeConfirmation14.py')
 assert m['base_test_sha256']==sha(w/'src/tests/native_scope_matrix.py')
 result=read(a/'complete.json')
 assert result['ok'] and len(result['checks'])==10 and len(result['selected'])==4
 samples,=[json.loads(t)for t in (a/'confirmation.jsonl').read_bytes().splitlines()]
 submitted=[r for r in samples if r.get('submitted')]
 assert submitted and all(r['phase']=='confirming' and r['owned']and r['verification']=='blocked' and r['remaining_ms']>0 and r['read_ms']<3500 for r in submitted)
 assert submitted[-1]['success'] and not any(r['success']for r in submitted[:-1])
 rows.append(dict(firmware=m['fw'],job='scopeUI/%03d'%v['index'],run=m['id'],lan_devices=len(result['selected']),assertions=len(result['checks']),observations=len(samples),fresh_at_submit=True,first_confirm_passed=submitted[0]['success'],unverified=sum(x.get('verification')=='unverified'for x in samples),expected='blocked',attempts=len(submitted),verified=submitted[-1]['verification'],accepted=submitted[-1]['success'],remaining_ms=submitted[-1]['remaining_ms'],test_sha256=m['tester_sha256'],manifest_sha256=sha(d/'manifest.json'),capture_sha256=sha(a/'confirmation.jsonl'),result_sha256=sha(a/'complete.json')))
table('setup-confirmation',rows)
print('confirmations',len(rows),'first passed',sum(r['first_confirm_passed']for r in rows),'unverified',sum(r['unverified']for r in rows))
