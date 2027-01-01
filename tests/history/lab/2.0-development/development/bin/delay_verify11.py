if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v11'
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

wire={'udp4','udp6','tcp4','tcp6'}
proof=[]
for r,d,m in campaign('delayProof'):
 f=d/'steady'
 samples=read(f/'samples.json')
 result=read(f/'complete.json')
 assert result['ok'] and result['original_configuration_restored'] and not result.get('cleanup_error')
 assert result['samples']==len(samples)==3 and [v['target']for v in samples]==[3.25,5.47,8.1]
 assert (d/'test.log').read_text().count('PASS lock delay ')==3
 for v in samples:
  b,h,a=v['before'],v['held'],v['after'][-1]
  assert b['tick']==h['tick']<a['tick'] and h['up']-b['tick']>=v['target']-.001
  assert min(b['effective_s'])>=4 and b['all_up'] and h['generation']
  assert set(v['restored_wire'])==wire and all(v['restored_wire'].values())
  blocked=v.get('blocked_wire',{})
  if v['target']>7:assert not h['effective_s'] and set(blocked)==wire and not any(blocked.values())
  assert a['fast_phase']=='normal' and a['effective_s'] and not a['holding'] and a['heartbeat_allowed'] and a['probe_ok']
  proof.append(dict(job=r['job'],firmware=r['firmware'],target_sec=v['target'],elapsed_sec=round(h['up']-b['tick'],3),lease_present=bool(h['effective_s']),stale=h['heartbeat_stale'],blocked_proofs=len(blocked),restored_proofs=len(v['restored_wire']),recovery_verified_sec=round(a['up']-v['released'],3),hold_seen=any(p.get('holding') for p in v['after']),profiles_sha256=sha(f/'samples.json')))
assert len(proof)==6 and {r['firmware']for r in proof}=={'is24','ow25'}
table('delay-injection',proof)
print('lock delays',len(proof),sum(v['blocked_proofs'] for v in proof),sum(v['restored_proofs'] for v in proof))
