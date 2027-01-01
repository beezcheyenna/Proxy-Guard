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

import statistics as st,collections,itertools
assert not os.getenv('PYTHONOPTIMIZE')
checks=[];audits=[];details=[];summary=[]
phases=['stopped','disabled','web','public','lite']
patterns=re.compile(r'(?i)\bsegfault\b|segmentation fault|general protection fault|kernel panic|BUG: |double free|use-after-free|corrupted size|malloc\(\):|illegal instruction|stack smashing|assertion failed|oom-kill:|invoked oom-killer|out of memory|killed process [0-9]+|uncaught exception|stack traceback:|Traceback \(most recent|syntax error|attempt to (?:call|index) (?:a|field)|Exception while executing|unhandled promise rejection|ReferenceError:|procd:.*crash loop|proxy[-_ ]guard.*(?:command not found|cannot load|error loading|symbol not found|not executable|not a function|permission denied|No such file or directory|invalid argument)')
def lines(p):return [json.loads(l)for l in p.read_text().splitlines()if l]
def audit(row,kind):
 batch=row.get('batch','perf-data');name=row['run'];p=row['profile'];cpu=int(row['vCPU'])
 d=o/batch/p/kind/name;ev=d/'evidence'
 manifest=d/'manifest.json'
 assert sha(manifest)==row['manifest_sha256'] and sha(ev/'samples.jsonl')==row['samples_sha256'] and sha(ev/'metrics.jsonl')==row['raw_sha256']
 m=read(manifest)
 assert m['powered_off'] and m['status']==0 and m['ok'] and m['stopped'] and m['test']=='repeat'
 assert m['kvm']['enabled'] and m['fw']==row['firmware'] and m['cpu']==cpu and m['command'][m['command'].index('-smp')+1]==str(cpu)
 assert len(m['base_sha256'])==64
 files=sorted(set(d.glob('*.log'))|set(d.glob('*.tail'))|set(ev.glob('*.log')))
 for file in files:
  string=file.read_text(errors='replace')
  flag=patterns.search(string)
  if flag:raise ValueError((name,file.name,flag.group(0)[:80]))
  checks.append([name,str(file.relative_to(d)),sha(file)])
 wire=lines(ev/'log-gap-wire.jsonl')
 assert [r['phase']for r in wire]==['initial','after-web','after-public','after-lite'],name
 for flow in wire:
  assert flow['expected'] is True and flow['results']=={k:True for k in ['4-tcp','4-udp','6-tcp','6-udp']}
 assert all(s.get('confirmed_in') is not None for s in lines(ev/'stops.jsonl'))
 metrics=lines(ev/'metrics.jsonl')
 readings=[r for r in lines(ev/'samples.jsonl') if r['tag']!='baseline']
 assert len(metrics)==len(readings)==10
 assert {v['tag']for v in readings}=={state+str(i)for state in phases for i in (0,1)}
 for v,t in zip(readings,metrics):
  assert v['tag']==t['tag'] and not t['unstable']
  state=v['tag'][:-1]
  a=v['rows']
  assert len(a)==t['samples'] and all(a[k+1]['t']>s['t']for k,s in enumerate(a[:-1]))
  gap=[s['t']-b['t']for s,b in zip(a[1:],a)]
  elapsed=a[-1]['t']-a[0]['t']
  assert abs(elapsed-t['seconds'])<.001
  roles=set(t['p'])
  assert all(set(point['r'])==roles for point in a)
  hold=[ix for ix,point in enumerate(a) if point['holding'] is True]
  if name=='ow25-repeat2-sample-189e4c' and v['tag']=='public1':
   assert hold==[16,17] and t['held']==2 and all(p['healthy'] for p in a)
   assert a[17]['phase']=='blocked' and a[19]['phase']=='healthy' and a[19]['fast']=='normal'
   assert a[19]['probe']>a[17]['probe'] and max(gap)>3
   events=lines(ev/'final/fast-events.jsonl')
   record=[k for k in events if 449<=k['recorded_uptime']<509]
   assert [k['event'] for k in record]==['fast_blocked','fast_restored','fast_normal']
   assert record[0]['incident']['causes']=={'interruption':True}
   save('initial-cpu-observation',dict(run=name,firmware=m['fw'],profile=p,stage=v['tag'],held_rows=hold,max_sample_gap_s=round(max(gap),5),events=[dict(event=k['event'],uptime_s=k['recorded_uptime'])for k in record],process_turnover=False,interrupted_samples=2,samples=len(a),event_log_sha256=sha(ev/'final/fast-events.jsonl'),samples_sha256=sha(ev/'samples.jsonl'),finding='Two consecutive holding samples followed a sampling delay. The recorded status returned to healthy with a newer successful probe. Traffic checks bracketed the mode and do not establish packet delivery during the hold. The exact trigger is unknown.'))
  else:assert not hold
  rss=st.median(sum(q[4]for q in s['r'].values())for s in a)
  assert rss==t['rss']
  self_ticks=child_ticks=0
  for role,col in t['p'].items():
   unique={tuple(s['r'][role][:2]) for s in a}
   assert len(unique)==1
   delta=[a[-1]['r'][role][i]-a[0]['r'][role][i]for i in (2,3)]
   assert all(ticks>=0 for ticks in delta)
   assert all(abs(ticks/elapsed-n)<=.00051 for ticks,n in zip(delta,col))
   self_ticks+=delta[0];child_ticks+=delta[1]
  combined=(self_ticks+child_ticks)/elapsed
  assert abs(combined-t['pg'])<.0051
  details.append(dict(batch=batch,profile=p,firmware=m['fw'],vCPU=cpu,mode=kind,state=state,window=int(v['tag'][-1])+1,samples=len(a),seconds=round(elapsed,5),max_gap=round(max(gap),5),rss_KiB=rss,self_pct=round(self_ticks/elapsed,5),waited_children_pct=round(child_ticks/elapsed,5),total_pct=round(combined,5),guest_pct=t['percent_vm'],sampler_pct=t['sample_overhead'],run=name))
 audits.append(dict(batch=batch,profile=p,firmware=m['fw'],vCPU=cpu,mode=kind,run=name,logs=len(files),samples=sum(len(r['rows'])for r in readings),wire_trials=len(wire)*4,wire_sha256=sha(ev/'log-gap-wire.jsonl'),base_sha256=m['base_sha256'],stable=True))
each=[('initial-cpu-runs','bench')]
if os.getenv('INTERIM'):each=[('quiet-cpu-runs','quiet')]
for ds,kind in each:
 for row in csvs(ds):audit(row,kind)
assert len({r['run']for r in audits})==len(audits)
assert len(details)==10*len(audits)
print('checked performance runs, windows, raw observations, files, traffic probes',len(audits),len(details),sum(z['samples']for z in audits),len(checks),sum(z['wire_trials']for z in audits))
for (kind,profile,state,cpu)in sorted(set((x['mode'],x['profile'],x['state'],x['vCPU'])for x in details)):
 g=[x for x in details if (x['mode'],x['profile'],x['state'],x['vCPU'])==(kind,profile,state,cpu)]
 assert {z['firmware']for z in g}=={'ow24','ow25'}
 summary.append(dict(profile=profile,mode=kind,vCPU=cpu,state=state,windows=len(g),mean_pct=round(st.mean(r['total_pct']for r in g),4),median_pct=round(st.median(r['total_pct']for r in g),4),mean_self_pct=round(st.mean(r['self_pct']for r in g),4),mean_waited_children_pct=round(st.mean(r['waited_children_pct']for r in g),4),pmin_pct=min(r['total_pct']for r in g),pmax_pct=max(r['total_pct']for r in g),mean_total_vm_pct=round(st.mean(r['guest_pct']for r in g),4)))
if not os.getenv('INTERIM'):
 assert len(audits)==6 and len(details)==60
 table('initial-cpu-audit',audits);table('initial-cpu-observations',details);table('initial-cpu-accounting',summary)
 save('initial-performance-audit',dict(manifests=len(audits),windows=len(details),logs=len(checks),log_set_sha256=hashlib.sha256(json.dumps(checks,separators=(',',':')).encode()).hexdigest(),wire_probes=sum(r['wire_trials']for r in audits),samples=sum(z['samples']for z in audits),user_hz=100,metric='percent of one guest vCPU from self and waited child ticks'))
