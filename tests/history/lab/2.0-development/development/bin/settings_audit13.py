if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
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

new=[ 'one apply survives a briefly held setup lock without a resubmission','prolonged setup contention leaves the draft and live configuration intact']
new+=['a concurrent off survives '+x+' and is confirmed separately'for x in ('preflight','rollback','success','off')]
new+=['a pending rollback retries without overwriting a newer CLI commit','the same failed trial is restored after the UCI file is released','an invalid external configuration is recovered (0 bytes)','an invalid external configuration is recovered (19 bytes)']
checks=[]
for key,roundnum,total in [('setupRoundOne',1,2),('setupFinal',2,2),('setupExtended',2,2),('vendorConfig1',1,4),('vendorConfig2',2,4)]:
 rows=list(campaign(key))
 assert len(rows)==total
 for r,e,m in rows:
  assert m['tester_sha256']==sha(w/'src/tests/native_setup.py')
  assert m['ok'] and m['kvm']['enabled'] and m['powered_off'] and m['stopped'] and m['status']==0
  f=e/'native-setup.json';j=read(f)
  assert j['ok'] and j['round']==roundnum and len(j['checks'])>=40
  for item in new:assert j['checks'].count(item)==1,(key,item,j['checks'][-10:])
  t=j['lock_wait']
  assert .35<=t['released_seconds']<15 and 1.9<=t['busy_seconds']<10
  checks.append(dict(job=r['job'],run=r['run'],firmware=m['fw'],round=roundnum,tests=len(j['checks']),conflict_controls=len(new),commit_preserved=True,draft_preserved=True,rollback_resumed=True,invalid_restored=True,held_seconds=.35,released_seconds=round(t['released_seconds'],4),busy_seconds=round(t['busy_seconds'],4),source_sha256=m['tester_sha256'],proof_sha256=sha(f)))
assert {(x['firmware'],x['round'])for x in checks}=={(k,t)for k in 'ow24 ow25 is24 is25 im24 im25'.split()for t in [1,2]}
table('setup-contention',checks)
print(len(checks),'successful transactions tests',sum(r['tests']for r in checks),'checks, released max',max(r['released_seconds']for r in checks),'busy max',max(r['busy_seconds']for r in checks))
