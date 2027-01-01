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

import statistics,math
def parse(f):return list(csv.DictReader(f.open()))
def dif(a,b,k):return int(b[k])-int(a[k])
def choose(rs,first,last,k):
 return [i for i in rs if first<=int(i[k])<=last]
def inside(rs,t):return int(rs[t]['up_us'])/1e6
def intervals(p,k,div):return [round(dif(x,y,k)/div,4) for x,y in zip(p,p[1:])]
def percentile(seq,p):return sorted(seq)[math.ceil(len(seq)*p)-1]
import collections
samples=[];incidents=[];profile=[]
for f in sorted(o.glob('activity/*/manifest.json')):
 d=f.parent;m=read(f);e=d/'evidence'
 if not m.get('stopped'): continue
 assert m['kvm']['enabled'] and m['powered_off'] and m['status']==0
 assert m['meter_sha256']==sha(w/'opt/proto'/('cadence-task-'+m['fw'][-2:]))
 p=parse(e/'cadence.csv')
 timing=d/'host-cpu.csv' if (d/'host-cpu.csv').exists() else d/'host.csv'
 cpu=[v for v in parse(timing) if v['role']=='cpu']
 assert len({v['tid']for v in cpu})==1 and len(p)>1000 and len(cpu)>1000 and min(int(k['available'])for k in p)>0,(len(p),len(cpu))
 gaps=intervals(p,'up_us',1000)
 hg=intervals(cpu,'mono_us',1000)
 base=dict(firmware=m['fw'],profile=m['combo'],run=m['id'])
 record=dict(**base,guest_samples=len(p),host_samples=len(cpu),min_available_kib=min(int(q['available'])for q in p),guest_p99_ms=percentile(gaps,.99),max_guest_ms=max(gaps),max_host_ms=max(hg),max_host_cpu_wait_ms=max(intervals(cpu,'wait_ns',1e6)),sample_process_cpu_ms=round(int(p[-1]['self_us'])/1000,2),sample_log_sha256=sha(e/'cadence.csv'),host_sample_sha256=sha(timing),source_sha256=sha(w/'opt/proto/taskmeter11.c'),client_pass=m['ok'])
 batches=collections.defaultdict(dict)
 log=e/'activity.csv'
 ts=parse(log)
 for row in ts:batches[int(row['up_us'])][row['tid'],row['start_ticks']]=row
 assert len(ts)>10000 and len(batches)>130
 record.update(threads_log_sha256=sha(log),sweeps=len(batches),peak_runnable=max(int(r['runnable'])for r in p),peak_blocked=max(int(r['blocked'])for r in p))
 def leading(counts):
  return ' '.join('%s=%d'%(k,n)for k,n in counts.most_common(8)if n>0)
 def ch(old,row):
  return dif(old,row,'user')+dif(old,row,'system')
 for prev,point in zip(p,p[1:]):
  us=int(point['up_us']);gap=dif(prev,point,'up_us')
  if gap<=320000 and int(point['runnable'])<7:continue
  now=batches[us];assert now
  times=[t for t in batches if t<us]
  if not times:continue
  then=max(times);before=batches[then]
  dt=collections.Counter()
  runnable=collections.Counter()
  new=collections.Counter()
  for key,z in now.items():
   task=z['task']
   if key in before:dt[task]+=ch(before[key],z)
   else:new[task]+=1
   if z['status']=='R':runnable[task]+=1
  after=[t for t in batches if t>us]
  following=collections.Counter()
  if after:
   for key,z in batches[min(after)].items():
    if key in now:following[z['task']]+=ch(now[key],z)
  profile.append(dict(**base,guest_s=us/1e6,interval_ms=gap/1000,runnable=point['runnable'],blocked=point['blocked'],user_ticks=dif(prev,point,'user'),system_ticks=dif(prev,point,'system'),idle_ticks=dif(prev,point,'idle'),io_ticks=dif(prev,point,'iowait'),previous_sweep_ms=(us-then)/1000,tasks_runnable=leading(runnable),new_tasks=leading(new),ticks_from_previous_sweep=leading(dt),ticks_to_next_sweep=leading(following)))
 samples.append(record)
 print(m['fw'],m['combo'],record['min_available_kib'],max(gaps),max(hg),record['max_host_cpu_wait_ms'],m['ok'])
 for mode in ['public','web']:
  history=[json.loads(l) for l in (e/'client-pair'/mode/'pg-native-status-history.jsonl').read_text().splitlines()]
  for a,b in zip(history,history[1:]):
   t0=a['observed_monotonic'];t1=b['observed_monotonic']
   fw=a['status']['fast_watch']
   if t1-t0<2.4 or fw.get('phase')!='sensitive':continue
   points=choose(p,(t0-.4)*1e6,(t1+.4)*1e6,'up_us')
   assert len(points)>=2
   i,j=points[0],points[-1]
   rows=choose(cpu,int(i['wall_us'])-250000,int(j['wall_us'])+250000,'wall_us')
   assert len(rows)>2
   extra={name: dif(i,j,name) if min(int(i[name]),int(j[name]))>=0 else ''for name in ('user','system','idle','iowait','steal','pgmajfault','pgscan_direct','pgscan_kswapd','allocstall_normal','compact_stall','cpu_pressure','io_pressure','memory_pressure','oom_kill')}
   result=dict(**base,mode=mode,guest_s=round(t0,3),elapsed_ms=round(1000*(t1-t0),3),stable_elapsed=fw.get('stable_elapsed'),guest_ticks=len(points),guest_largest_ms=max(intervals(points,'up_us',1000)),on_cpu_ms=round(dif(rows[0],rows[-1],'cpu_ns')/1e6,4),host_wait_ms=round(dif(rows[0],rows[-1],'wait_ns')/1e6,4),host_largest_ms=max(intervals(rows,'mono_us',1000)),**extra)
   print('gap',mode,result['elapsed_ms'],len(points),result['guest_largest_ms'],result['on_cpu_ms'],result['host_wait_ms'],extra['pgscan_direct'],extra['system'],extra['idle'])
   incidents.append(result)
if not os.getenv('INTERIM'):
 assert len(samples)>=2
 table('activity-meter',samples)
 if profile:table('activity-samples',profile)
 if incidents:table('activity-gaps',incidents)
