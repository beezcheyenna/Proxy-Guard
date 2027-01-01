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

import datetime,collections
pilot=os.environ.get('INTERIM')=='1'
checks=['tcp4','udp4','tcp6','udp6']
def idle(k,m,folder):
 assert m['stopped'] and m['powered_off'] and m['kvm']['enabled'] and m['status']==0
 assert m['server']=='sing-box' and m['mode']=='public' and m['combo']=='pwx' and m['duration_seconds']==7200
 assert m['tester_sha256']==sha(w/'opt/proto/endurance11.py')
 ev=folder/'steady'
 data=read(ev/'samples.json');info=read(ev/'complete.json')
 assert data==[json.loads(x)for x in(ev/'observations.jsonl').read_bytes().splitlines()]
 assert info['original_configuration_restored'] and not info.get('cleanup_error')
 assert m['ok']==info['ok'] and data
 assert all(set(r['wire'])==set(checks) and all(type(b)==bool for b in r['wire'].values())for r in data)
 assert all(all(q['wire'].values())for q in data[:-1])
 last=data[-1]
 assert all(t['supervision']['restart_count']==0 for t in data)
 assert len({tuple((k,v['pid'],v['started'])for k,v in sorted(s['processes'].items()))for s in data})==1
 lost=[z for z in checks if not last['wire'][z]]
 res=dict(job=k,firmware=m['fw'],run=m['id'],passed=m['ok'],records=len(data),attempted=4*len(data),successes=4*len(data)-len(lost),unsuccessful=len(lost),failed_protocols=' '.join(lost),largest_interval_s=round(max(y['elapsed']-x['elapsed']for x,y in zip(data,data[1:])),3),sampled_enforcement=last['status']['enforcement'],failed_at_utc='',gate='',kernel_counter_change=0,timeout_seconds='',followup_enforcement='',followup_s='',automatic_restart_count=0,configuration_restored=True,data_sha256=sha(ev/'samples.json'),proof_sha256=sha(ev/'complete.json'))
 if m['ok']:
  assert len(data)==480 and not lost and last['elapsed']>7180
 else:
  assert lost==['udp4','udp6'] and all(last['wire_detail'][ch]['error']=='timed out'for ch in lost)
  before=data[-2]['status'];during=last['status'];after=last['live_after_failure']
  assert during['enforcement']=='blocked' and during['block_reasons']==['permit'] and during['fast_watch']['holding']
  assert during['phase']=='recovering' and after['phase']=='healthy' and after['enforcement']=='allowing'
  assert last['service_gate_sample']['timeout']==6
  key=lambda value:{v['reason']:v['packets']for v in value['permit']['counters']['decision']}
  a=key(before);b=key(after)
  assert set(a)==set(b)=={'services','official_https','permit'} and a['services']<b['services']
  assert all(a[k]==b[k] for k in ['official_https','permit'])
  assert 0<after['sampled_at']-during['sampled_at']<=10
  logs=(folder/'system.log').read_text(errors='replace')
  assert '健康许可已过期' in logs and '代理验证通过' in logs
  res.update(failed_at_utc=datetime.datetime.fromtimestamp(during['sampled_at'],datetime.timezone.utc).isoformat(),gate='services',kernel_counter_change=b['services']-a['services'],timeout_seconds=last['service_gate_sample']['timeout'],followup_enforcement=after['enforcement'],followup_s=after['sampled_at']-during['sampled_at'])
 return res
result=[]
index={'ow24':'steadyMore/001','im24':'steadyMore/002','is24':'steadyAgain/001','ow25':'steadyAgain/000','im25':'steadyMore/000','is25':'steadyMore/003'}
records={}
if pilot:
 for entry in read(o/'campaigns/endurance/progress.json'):
  if entry['state'] in ('queued','running'):continue
  run=o/'runs'/entry['ref']
  records['endurance/%03d'%entry['index']]=(run/'evidence',read(run/'manifest.json'))
else:
 for group in ('endurance','steadyAgain','steadyMore'):
  for r,d,m in campaign(group,False):
   records[r['job']]=(d,m)
for name,(e,m) in sorted(records.items()):
 if not name.startswith('endurance/'):continue
 info=idle(name,m,e)
 nxt=index[m['fw']];info.update(repeat_job=nxt)
 if not pilot:
  dd,mm=records[nxt]
  assert mm['created']>m['created'] and mm['ok']
  assert all(mm[k]==m[k] for k in ('test','fw','base','combo','mode','server','transport','duration_seconds','tester_sha256'))
  repeat=idle(nxt,mm,dd)
  assert repeat['successes']==1920
  info.update(repeat_run=mm['id'],repeat_attempts=repeat['attempted'],repeat_unsuccessful=repeat['unsuccessful'],repeat_verified=repeat['passed'],repeat_data_sha256=repeat['data_sha256'])
 result.append(info)
print([(r['firmware'],r['records'],r['unsuccessful'],r['followup_s'])for r in result])
if not pilot:
 assert len(result)==6 and len(records)==12 and len({q['firmware']for q in result})==6
 table('initial-endurance',result)
