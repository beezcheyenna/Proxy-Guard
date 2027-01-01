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


stats=[];spans=[];cases=[];active=[]
for mf in (o/'runs').glob('ow2?-schedule_traffic-*/manifest.json'):
 m=read(mf)
 if not m.get('clock_probe_sha256'):continue
 e=mf.parent/'evidence'
 if not m.get('stopped'):active.append(m['id']);continue
 assert m['clock_probe_sha256']==sha(w/'bin/independentClock23.py')and m['dedicated_driver']==sha(w/'bin/clockWire23.py')
 assert m['kvm']['enabled'] and m['powered_off']and m['status']==0 and not any(m.get(n)for n in ('capture_error','export_error','end_error'))
 assert m['id']==mf.parent.name and m['clock_variant']==m['workload']and m['workload']in ('control','track')
 assert m['transport']=='socks'and m['server']=='sing-box'and m.get('pace')==1
 f=e/'traffic-comparison.json';a=read(f)
 assert a['reply_deadline_seconds']==2 and a['traffic_pace_factor']==1
 flag=m['workload']=='track'
 assert bool(a['plugin_disabled'])!=flag
 b=a['before']['counters'];c=a['after']['counters']
 ck=e/'independent-clock.jsonl'
 obs=[json.loads(l)for l in ck.read_bytes().splitlines()if l.endswith(b']')]
 states=[json.loads(l)for l in(e/'sampled.jsonl').read_bytes().splitlines()]
 delta=sum(u['packets']for u in c)-sum(u['packets']for u in b)
 if flag:
  assert b and c and a['nft_monitor']['permit_mentions']>0
 else:
  assert not b and not c and not a['nft_monitor']['permit_mentions']and all(u['enforcement']=='off'for u in states)
 compare={s['label']+'-'+s['type']for s in a['streams']}
 assert compare=={f'{x}-{y}-{z}'for x,y,z in itertools.product('46',('udp','tcp'),('existing','new'))}
 assert len(obs)>200
 clocks=[]
 for p,q in zip(obs,obs[1:]):
  wall=q[0]-p[0];gap=q[1]-p[1];elapsed=q[2]-p[2]
  assert gap>0 and elapsed>=0
  clocks.append(gap)
  if gap>=0.5:spans.append(dict(firmware=m['fw'],guard_enabled=flag,trial=m['clock_round'],run=m['id'],start_utc=p[0],end_utc=q[0],wall_gap_s=round(wall,4),guest_monotonic_delta=round(gap,4),observer_cpu_delta=round(elapsed,5)))
 errors=0;total=0;failed_near=0
 for s in a['streams']:
  rows=[json.loads(l) for l in(e/(s['label']+'-'+s['type']+'.jsonl')).read_bytes().splitlines()]
  assert len(rows)==s['samples'] and sum(bool(x.get('error'))for x in rows)==s['failures']
  errors+=s['failures'];total+=s['samples']
  for r in rows:
   if not r.get('error'):continue
   if any(v[1]-u[1]>=.5 and r['up']<v[1] and r['up']+r['ms']/1000>=u[1] for u,v in zip(obs,obs[1:])):failed_near+=1
 if m['ok']:assert not m['test_rc'] and (not flag or not errors) and b==c
 k='trial'+str(m['clock_round'])+'-'+m['workload']
 stats.append(dict(job=k,run=m['id'],firmware=m['fw'],transport=m['transport'],workload=m['workload'],guard_enabled=flag,passed=m['ok'],probes=total,errors=errors,manifest_sha256=sha(mf),data_sha256=sha(f),trial=m['clock_round'],first_sample=obs[0][0],last_sample=obs[-1][0],clock_samples=len(obs),near_clock_gap=failed_near,max_clock_interval_s=round(max(clocks),4),max_clock_cpu_s=round(max(u[3]for u in obs),5),kernel_count_delta=delta,all_status_samples_allowing=all(t['enforcement']=='allowing'for t in states),all_status_samples_off=all(t['enforcement']=='off'for t in states),observer_sha256=sha(ck)))
if stats:table('wire-observations',stats)
if spans:table('paired-clock-gaps',spans)
for n in sorted(set(x['trial']for x in stats)):
 pair=[x for x in stats if x['trial']==n]
 if len(pair)!=2 and os.getenv('INTERIM'):continue
 assert len(pair)==2 and {x['guard_enabled']for x in pair}=={False,True}
 enabled=next(x for x in pair if x['guard_enabled']);control=next(x for x in pair if not x['guard_enabled'])
 assert enabled['firmware']==control['firmware']
 overlap=min(x['last_sample']for x in pair)-max(x['first_sample']for x in pair)
 cases.append(dict(trial=n,firmware=enabled['firmware'],overlap_s=round(overlap,4),on_intervals=enabled['clock_samples']-1,off_intervals=control['clock_samples']-1,on_longest_interval=enabled['max_clock_interval_s'],off_longest_interval=control['max_clock_interval_s'],on_errors=enabled['errors'],off_errors=control['errors'],guard_counter_increase=enabled['kernel_count_delta'],on_passed=enabled['passed'],off_passed=control['passed']))
if cases:table('paired-clock-reports',cases)
print(cases,'active',len(active))
if not os.getenv('INTERIM'):
 assert len(cases)>=2 and not active
 save('paired-clock-summary',dict(parallel_comparisons=len(cases),attempts=len(stats),completed=sum(bool(r['passed'])for r in stats),exchanges=sum(x['probes']for x in stats),overlap_s=[v['overlap_s']for v in cases],errors=sum(x['errors']for x in stats),errors_during_clock_gap=sum(x['near_clock_gap']for x in stats),scope='Independent guest monotonic samples at 115 ms intervals in separate KVM instances. Clock gap overlap requires an interval of at least 500 ms. The traffic sample timeout remains 2 s. These supplemental instrumented cases are separate from exact retries.'))
