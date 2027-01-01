if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,json,os,re,statistics as st,hashlib,itertools,collections
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']); dest=o/'results'
assert w==P.cwd() and w in o.parents and dest.is_dir()
profiles=['ref1','v7',o.name]
states=['stopped','disabled','web','public','lite']
goals=dict(disabled=0.5,web=5,public=10)
measurements=[];aggregate=[];refs=[];issues=[]
avg=lambda xs:round(st.mean(list(xs)),4)
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def table(name,rows):
 if not rows:return
 with (dest/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as h:
  obj=csv.DictWriter(h, list(rows[0]));obj.writeheader();obj.writerows(rows)
for profile,fw,cpu in itertools.product(profiles,['ow24','ow25'],[2]):
 dirs=sorted(d for stage in ('perf-data','perf-r2','perf-r3') for d in (o/stage/profile/'quiet').glob(f'{fw}-repeat{cpu}-*'))
 for d in dirs:
  record=json.loads((d/'manifest.json').read_text())
  if not record.get('stopped'):continue
  valid=bool(record.get('ok')and record.get('powered_off') and record.get('status')==0 and record['cpu']==cpu and record.get('kvm',{}).get('enabled') and not any(record.get(k)for k in ['export_error','end_error','error','capture_error']))
  m=d/'evidence/metrics.jsonl'
  if not valid:
   issues.append([profile,d.name,record.get('phase'),record.get('failure_phase')]);continue
  raw=[json.loads(l)for l in m.read_text().splitlines()]
  assert len(raw)==10 and {v['tag']for v in raw}=={s+str(i)for s in states for i in range(2)},d.name
  refs.append(dict(batch=d.parents[2].name,profile=profile,firmware=fw,vCPU=cpu,run=d.name,raw_sha256=sha(m),samples_sha256=sha(m.parent/'samples.jsonl'),manifest_sha256=sha(d/'manifest.json')))
  for v in raw:
   state=v['tag'][:-1];s=v['samples']
   assert not v['unstable'] and not v['held'],(d.name,v)
   assert set(v['p'])==({'setup'} if state=='stopped' else {'daemon','supervisor','fast_watch','heartbeat_watch','setup'}),(d.name,v)
   expected=20 if state=='stopped' else (60 if cpu==2 else (35 if state=='disabled'else 36))
   assert s==expected+1 and expected-.01<=v['seconds']<expected+2,(d.name,v)
   if state in ['lite','web','public']:
    assert v['modes']==['public' if state=='public'else'web'] and v['ok']==s and v['pids'][1]>v['pids'][0],(d.name,v)
   elif state=='disabled':
    assert v['ok']==0 and v['phases']==['disabled'],(d.name,v)
   assert abs(sum(sum(t)for t in v['p'].values())-v['pg'])<.001,(d.name,v)
   measurements.append(dict(batch=d.parents[2].name,profile=profile,firmware=fw,vCPU=cpu,state=state,window=int(v['tag'][-1])+1,seconds=round(v['seconds'],5),samples=s,one_logical_CPU_pct=v['pg'],rss_process_sum_KiB=v['rss'],vm_CPU_pct=v['percent_vm'],guest_forks_per_sec=v['nproc'],successful_samples=v['ok'],holding=v['held'],unstable=len(v['unstable']),run=d.name))
for fw,cpu,state in itertools.product(['ow24','ow25','both'],[2,1,4],states):
 groups=[[m for m in measurements if m['profile']==p and m['vCPU']==cpu and m['state']==state and fw in (m['firmware'],'both')]for p in profiles]
 if not all(groups):continue
 if fw=='both' and any({m['firmware']for m in g}!={'ow24','ow25'}for g in groups):continue
 assert len(groups[0])==len(groups[1])==len(groups[2])
 a,middle,b=[avg(r['one_logical_CPU_pct']for r in g)for g in groups]
 ar,mrss,br=[avg(r['rss_process_sum_KiB']for r in g)for g in groups]
 aggregate.append(dict(firmware=fw,vCPU=cpu,state=state,windows_each=len(groups[0]),seconds_each=round(sum(r['seconds']for r in groups[0])),repaired_1x_pct=a,previous_2_pct=middle,version_2_pct=b,change_from_previous_pct=round(100*(b-middle)/middle,2) if middle else None,previous_rss_sum_KiB=mrss,reduction_pct=round(100*(a-b)/a,2) if a else None,repaired_1x_rss_sum_KiB=ar,version_2_rss_sum_KiB=br,goal_pct=goals.get(state)))
table('pooled-cpu-windows',measurements);table('pooled-cpu',aggregate); table('pooled-cpu-runs',refs)
print(len(refs),'successful paired profile runs, windows',len(measurements),'other results',issues)
for r in aggregate:
 if r['state'] in goals and (r['firmware']=='both' or r['vCPU']==2):print(*(r[n]for n in ('firmware','vCPU','state','repaired_1x_pct','version_2_pct','reduction_pct','repaired_1x_rss_sum_KiB','version_2_rss_sum_KiB')))

assert len(measurements)==180

assert not issues and len(refs)==18
assert {(r['batch'],r['firmware'],r['profile'])for r in refs}==set(itertools.product(['perf-data','perf-r2','perf-r3'],['ow24','ow25'],profiles))
balanced=[]
for fw,state in itertools.product(['ow24','ow25','both'],states):
 for key in ['perf-data','perf-r2','perf-r3']:
  data=[[r['one_logical_CPU_pct']for r in measurements if r['profile']==p and fw in ('both',r['firmware']) and r['batch']==key and r['state']==state]for p in profiles]
  assert all(len(g)==(4 if fw=='both' else 2)for g in data)
  first,prev,now=map(avg,data)
  balanced.append(dict(batch=key,firmware=fw,state=state,repaired=first,previous=prev,optimized=now,optimized_minus_previous_pp=round(now-prev,5)))
table('pooled-by-batch',balanced)
