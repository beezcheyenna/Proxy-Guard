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

import datetime,statistics,collections
utc=lambda t:datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='seconds')
def completed_long(group):
 if group!='endurance':
  yield from campaign(group)
  return
 # The full, separately scheduled six-firmware cohort. Keep the earlier cohort in the raw ledger.
 original={m['fw']:(r,d,m)for r,d,m in campaign('endurance',False)}
 repeats=[*campaign('steadyAgain'),*campaign('steadyMore')]
 if not os.getenv('INTERIM'):
  assert len(repeats)==len(original)==6
  assert {v['fw'] for _,_,v in repeats}==set(original)=={'ow24','ow25','im24','im25','is24','is25'}
 for r,d,m in repeats:
  if m['fw'] not in original and os.getenv('INTERIM'):continue
  earlier,_,base=original[m['fw']]
  assert earlier['start_utc']<r['start_utc'] and earlier['run']!=r['run']
  for k in ['fw','mode','test','combo','server','transport','duration_seconds','tester_sha256','base']:
   assert base[k]==m[k],(k,base.get(k),m.get(k))
  assert m['tester_sha256']==sha(w/'opt/proto/endurance11.py')
  yield r,d,m
job,e,m=next((j,d,v)for j,d,v in completed_long('endurance') if v['fw']=='is24')
assert m['fw']=='is24' and job['passed']=='True'
comparisons=[]
for group in ('traceConfirm',):
 r,ev,meta=next(campaign(group))
 for k in ('fw','mode','combo','server','base','test','transport','duration_seconds'):
  assert m[k]==meta[k]
 assert meta['tester_sha256']==sha(w/'opt/proto/longtrace11.py')
 folder=ev/'steady'
 final=read(folder/'complete.json');points=read(folder/'samples.json')
 assert final['ok'] and final['original_configuration_restored'] and len(points)==480
 assert all(all(v['wire'].values()) and v['supervision']['restart_count']==0 for v in points)
 assert len({tuple((k,v['pid'],v['started']) for k,v in sorted(s['processes'].items()))for s in points})==1
 assert points[-1]['elapsed']>=7184
 comparisons.append(dict(job=r['job'],run=r['run'],fw=r['firmware'],period_s=15,seconds=7200,samples=len(points),passed=4*len(points),failed=0,role_restarts=0,config_restored=True,watch_state_capture=(group=='traceConfirm'),sample_sha256=sha(folder/'samples.json'),completion_sha256=sha(folder/'complete.json'),tester_sha256=meta['tester_sha256']))
table('steady-rechecks',comparisons)
watch=folder/'watch-health.jsonl'
data=[json.loads(row)for row in watch.read_bytes().splitlines()]
record=[(x,x['fields']['fast'])for x in data if 'fast'in x['fields']]
assert len(record)>5500
start=next(x['since_start'] for x,k in record if k.get('phase')=='normal')
sub=[(x,k)for x,k in record if x['since_start']>=start]
notices=[(v.get('notice'),utc(s['wall']))for s,v in sub if v.get('notice')]
print('fast published',len(record),'after normal',len(sub),'notices',notices[:14])
print('states',collections.Counter(v['phase'] for _,v in sub),'down',sum(not v['all_up']for _,v in sub))
keys=('tcp','udp','dns')
states=[dict(up=round(q['since_start'],3),utc=utc(q['wall']),phase=v.get('phase'),change=v.get('notice'),all_up=v.get('all_up'),remote_up=v.get('remote_up'),trip=v.get('trip'),holding=v.get('holding'),lease=v.get('lease',{}).get('result'),identity_sha256=hashlib.sha256(json.dumps(v.get('identities',{}),sort_keys=True).encode()).hexdigest()) for q,v in sub]
table('steady-extra-states',states)
save('watch-observations',dict(run=meta['id'],published_samples=len(record),after_normal=len(sub),phase_counts=collections.Counter(v['phase']for v in states),listener_failures=sum(not v['all_up']for v in states),identity_hashes=len({v['identity_sha256']for v in states}),max_observation_gap_s=round(max(x['interval']for x in data),4),notices=notices,trace_sha256=sha(watch)))

assert sum(not v['all_up'] for v in states)==0 and all(v['phase']=='normal' and not v['holding']for v in states)
