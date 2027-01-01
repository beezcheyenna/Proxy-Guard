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

import datetime,statistics,collections
utc=lambda t:datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='seconds')
job,e,m=next((j,d,v)for j,d,v in campaign("endurance",False) if j['job']=='endurance/004')
assert m['fw']=='is24' and m['stopped'] and m['powered_off'] and m['failure_phase']=='test' and m['tester_sha256']==sha(w/'opt/proto/endurance11.py')
f=e/'steady'
j=read(f/'complete.json')
assert j['ok']==False and j['original_configuration_restored']
ss=read(f/'samples.json'); assert len(ss)==451 and ss==[json.loads(r)for r in (f/'observations.jsonl').read_bytes().splitlines()]
def health(sample):
 return sample['status']['fast_watch']['phase']=='normal' and sample['status']['enforcement']=='allowing' and all(sample['wire'].values())
assert all(health(s)for s in ss[:-1])
assert all(s['supervision']['restart_count']==0 and len(s['processes'])==4 for s in ss)
assert len({tuple((k,v['pid'],v['started'])for k,v in sorted(s['processes'].items()))for s in ss})==1
q=ss[-1]
assert q['elapsed']>=6750 and q['elapsed']<6751
incident=q['status']['fast_watch']['episode']
assert incident['causes']=={'interruption':True}
assert all(not v['ok'] and v['error']=='timed out'for v in q['wire_detail'].values()) and len(q['wire'])==4
for k in ('status','live_after_failure'):
 status=q[k];fw=status['fast_watch']
 assert status['enforcement']=='blocked' and status['block_reasons']==['permit']
 assert fw['holding'] and fw['phase']=='delay' and fw['tcp'] and fw['udp'] and fw['dns'] and not fw['stale']
 assert fw['lease_write']['result']=='revoked' and fw['permit_remaining']==0 and status['firewall_present']
assert q['service_gate_sample']['name']=='service_ifaces' and not q['service_gate_sample'].get('elem')
sets={r['set']['name']:r['set']for r in read(f/'nft-at-failure.json')['nftables']if 'set'in r}
assert not sets['service_ifaces'].get('elem') and not sets['healthy_ifaces'].get('elem')
events=[json.loads(l)for l in (e/'runtime/fast-events.jsonl').read_bytes().splitlines()]
last=events[-1]
assert last['event']=='fast_blocked' and last['time']==incident['started_at'] and not last['passwall_event']
successful=[v['last_success'] for v in q['supervision']['probe_progress'].values()]
assert len(successful)==2 and set(successful)=={last['time']-5}
entry=dict(job=job['job'],firmware=m['fw'],profile=m['combo'],backend=m['server'],run=m['id'],elapsed_s=round(q['elapsed'],3),event_utc=utc(last['time']),prior_healthy_samples=len(ss)-1,prior_successes=(len(ss)-1)*4,sample_after_event_s=q['status']['sampled_at']-last['time'],first_observed_wait_remaining_s=q['status']['fast_watch']['wait_remaining'],follow_up_wait_remaining_s=q['live_after_failure']['fast_watch']['wait_remaining'],denied={k:round(1000*(v['finished']-v['started']),2) for k,v in q['wire_detail'].items()},prior_heartbeat_and_probe_success_s=5,role_restarts=0,log_trigger=False,observation='A fast protection interruption was recorded, followed by a delayed state with permit withdrawn. The triggering observation was not preserved. The first later sample reported all local services present. The initial test stopped and restored its original configuration before the wait expired.',cause_verified=False,initial_config_restored=True,sha256=dict(nft=sha(f/'nft-at-failure.json'),fast_log=sha(e/'runtime/fast-events.jsonl'),observations=sha(f/'observations.jsonl'),samples=sha(f/'samples.json'),complete=sha(f/'complete.json')))
save('interrupted-steady',entry)
print('recorded interruption',entry['elapsed_s'],entry['prior_successes'],entry['event_utc'],entry['denied'])
if os.getenv('INTERIM'):exit(0)
comparisons=[]
for group in ('steadyRetry','longTrace'):
 r,ev,meta=next(campaign(group))
 for k in ('fw','mode','combo','server','base','test','transport','duration_seconds'):
  assert m[k]==meta[k]
 if group=='steadyRetry':assert meta['tester_sha256']==m['tester_sha256']
 else:assert meta['tester_sha256']==sha(w/'opt/proto/longtrace11.py')
 folder=ev/'steady'
 final=read(folder/'complete.json');points=read(folder/'samples.json')
 assert final['ok'] and final['original_configuration_restored'] and len(points)==480
 assert all(all(v['wire'].values()) and v['supervision']['restart_count']==0 for v in points)
 assert len({tuple((k,v['pid'],v['started']) for k,v in sorted(s['processes'].items()))for s in points})==1
 assert points[-1]['elapsed']>=7184
 comparisons.append(dict(job=r['job'],run=r['run'],fw=r['firmware'],period_s=15,seconds=7200,samples=len(points),passed=4*len(points),failed=0,role_restarts=0,config_restored=True,watch_state_capture=(group=='longTrace'),sample_sha256=sha(folder/'samples.json'),completion_sha256=sha(folder/'complete.json'),tester_sha256=meta['tester_sha256']))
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
