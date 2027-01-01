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

import itertools,statistics
stage=o/'perf-data'
hold=[];data=[];ids=[];retry=[]
for profile,fw in itertools.product(['ref1','v7','v13'],['ow24','ow25']):
 base,=(stage/profile/'quiet').glob(fw+'-repeat2-*')
 manifest=read(base/'manifest.json');ids.append(base.name)
 assert manifest['stopped']and manifest['powered_off']and manifest['ok'] and manifest['status']==0
 follow,=(o/'perf-r4'/profile/'quiet').glob(fw+'-repeat2-*');retry.append(follow.name)
 other=read(follow/'manifest.json')
 assert all(other[k]==manifest[k]for k in ('fw','test','base','base_sha256','cpu'))
 assert other['created']>manifest['created']
 ev=base/'evidence';path=ev/'metrics.jsonl'
 for line in path.read_bytes().splitlines():
  a=json.loads(line);assert not a['unstable']
  flag=a['held']>0
  data.append(dict(profile=profile,firmware=fw,run=base.name,tag=a['tag'],pg_percent_one_cpu=a['pg'],samples=a['samples'],held=a['held'],phases=' '.join(a['phases']),qualified_group=False,repeat_run=follow.name,metrics_sha256=sha(path),raw_samples_sha256=sha(ev/'samples.jsonl')))
  if flag:
   assert profile=='ref1' and fw=='ow24' and a['tag']=='web0' and a['held']==9
   log=ev/'final/fast-events.jsonl'
   events=[json.loads(v)for v in log.read_bytes().splitlines()]
   x,=[v['recorded_uptime']for v in events if v['event']=='fast_permit_expired' and a['start']<=v['recorded_uptime']<=a['end']]
   y=min(v['recorded_uptime']for v in events if v['event']=='fast_restored' and v['recorded_uptime']>=x)
   hold.append(dict(profile=profile,firmware=fw,tag=a['tag'],reason='permit expired during the baseline measurement',held_samples=9,expiry_uptime_s=x,restored_uptime_s=y,event_log_sha256=sha(log)))
assert len(hold)==1 and len(data)==60
report=w/'logs/during-perf4-v13.jsonl'
r=[json.loads(line)for line in report.read_bytes().splitlines()]
active={z[1]for v in r for z in v['q']}
assert not r[0]['q']and not r[-1]['q']and max(len(v['q'])for v in r)==6 and active==set(retry)
table('initial-quiet-samples',data)
save('quiet-repeat-conditions',dict(initial_runs=ids,observed=hold,initial_in_pooled_statistics=False,repeated_full_group=True,repeat_runs=retry,repeat_host_log_sha256=sha(report),concurrent_guests_at_most=6,no_other_guests=True))
print('one unsteady baseline window retained, repeated all six measurements')
