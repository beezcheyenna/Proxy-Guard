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



from statistics import mean
base=o/'concurrent24' if (o/'concurrent24').is_dir()else o
host=(base if base!=o else w/'logs')/'during-perf-v14.jsonl'
qs=[len(json.loads(t)['q'])for t in host.open('rb')if t.endswith(b'\n')]
assert max(qs)>6
profiles=['ref1','v7','v14']
modes=['stopped','disabled','web','public','lite']
labels={'ref1':'repaired_1x','v7':'previous_native','v14':'optimized_2'}
batchs=['perf-data','perf-r2','perf-r3']
expected={(b,p,fw,kind,cpu)for p,fw in itertools.product(profiles,['ow24','ow25'])for b,kind,cpu in [('perf-data','bench',v)for v in [1,2,4]]+[(b,'quiet',2)for b in batchs]}
partial=bool(os.getenv('INTERIM'))
notes=[];runs=[];observed=set();metrics=[]
def jsonl(f):return [json.loads(z)for z in f.read_bytes().splitlines()]
for b in batchs:
 for f in sorted((base/b).glob('*/*/*/manifest.json')):
  m=read(f);d=f.parent;e=d/'evidence'
  p,kind,fw,cpu=f.parents[2].name,f.parents[1].name,m['fw'],m['cpu']
  key=(b,p,fw,kind,cpu)
  assert key in expected and key not in observed and m['id']==d.name and m['role']=='repeat'+str(cpu)
  if not m.get('stopped')and partial:continue
  observed.add(key)
  assert m['stopped']and m['kvm']['enabled']and m['command'][m['command'].index('-nic')+1]=='none'
  success=bool(m.get('ok')and m.get('powered_off')and not m['status'] and not any(m.get(k)for k in ('export_error','end_error','capture_error','error')))
  summary=dict(batch=b,profile=labels[p],firmware=fw,mode=kind,vcpus=cpu,run=m['id'],guest_complete=success,held_samples=None,unstable_windows=None,probe_success=None,probes=None,windows=None,samples=None,manifest_sha256=sha(f),metrics_sha256=None,probe_sha256=None,memory_sha256=None)
  runs.append(summary)
  if not success:
   notes.append([d.name,'guest test did not finish successfully']);continue
  h=jsonl(e/'metrics.jsonl');flow=jsonl(e/'log-gap-wire.jsonl')
  assert len(h)==10 and {v['tag']for v in h}=={k+str(i)for k in modes for i in range(2)}
  assert [z['phase'] for z in flow]==['initial','after-web','after-public','after-lite']
  assert all(z['expected']and set(z['results'])=={'4-tcp','4-udp','6-tcp','6-udp'}for z in flow)
  count=sum(sum(v is True for v in z['results'].values())for z in flow)
  summary.update(held_samples=sum(v['held']for v in h),unstable_windows=sum(bool(v['unstable'])for v in h),probe_success=count,probes=16,windows=len(h),samples=sum(v['samples']for v in h),metrics_sha256=sha(e/'metrics.jsonl'),probe_sha256=sha(e/'log-gap-wire.jsonl'))
  if count<16:notes.append([d.name,'flow test'])
  memory={}
  if kind=='quiet':
   measurements=jsonl(e/'resident.jsonl')
   memory={v['stage']:list(v['fields'].values())for v in measurements}
   assert len(memory)==len(measurements)==10
   summary['memory_sha256']=sha(e/'resident.jsonl')
  for x in h:
   tag=x['tag'];state=tag[:-1];rss=anon=None
   expected_s=20 if state=='stopped'else 60 if cpu==2 else 35 if state=='disabled'else 36
   length_ok=bool(x['samples']==expected_s+1 and expected_s-.01<=x['seconds']<expected_s+2)
   if state in ('lite','public','web'):
    healthy=x['modes']==['public' if state=='public'else'web'] and x['ok']==x['samples'] and x['pids'][1]>x['pids'][0]
   elif state=='disabled':healthy=x['ok']==0 and x['phases']==['disabled']
   else:healthy=True
   stable=bool(not x['held'] and not x['unstable']and length_ok and healthy)
   if not stable:notes.append([d.name,tag,dict(held=x['held'],unstable=len(x['unstable']),expected_duration_and_samples=length_ok,status_count_and_mode_valid=healthy)])
   if memory:
    vals=memory[tag]
    rss=sum(v.get('Rss',v.get('VmRSS'))for v in vals)
    anon=sum(v['RssAnon']for v in vals)if all('RssAnon'in v for v in vals)else None
   metrics.append(dict(batch=b,profile=labels[p],firmware=fw,mode=kind,vcpus=cpu,run=m['id'],state=state,segment=tag,one_logical_cpu_pct=x['pg'],vm_cpu_pct=x['percent_vm'],process_rss_sum_kib=rss,anonymous_rss_sum_kib=anon,duration_s=round(x['seconds'],5),samples=x['samples'],held_samples=x['held'],unstable=len(x['unstable']),within_stability_criteria=stable))
if not partial:assert observed==expected
def av(g,k):return round(mean(x[k]for x in g),4)if g and all(x[k]is not None for x in g)else None
balanced=[]
for kind,cpu in [('quiet',2),('bench',1),('bench',2),('bench',4)]:
 for state in modes:
  groups=[[r for r in metrics if r['state']==state and r['mode']==kind and r['vcpus']==cpu and r['profile']==labels[p]]for p in profiles]
  if not all(groups):continue
  if len({frozenset((r['batch'],r['segment'],r['firmware'])for r in g)for g in groups})>1:continue
  result=dict(mode=kind,vcpus=cpu,state=state,windows_each=len(groups[0]))
  for p,g in zip(profiles,groups):
   name=labels[p];result.update({name+'_one_cpu_pct':av(g,'one_logical_cpu_pct'),name+'_rss_kib':av(g,'process_rss_sum_kib'),name+'_anon_kib':av(g,'anonymous_rss_sum_kib'),name+'_held_samples':sum(r['held_samples']for r in g),name+'_unstable_windows':sum(not r['within_stability_criteria']for r in g)})
  first,last=[result[v+'_one_cpu_pct']for v in ['repaired_1x','optimized_2']]
  result['cpu_reduction_pct']=round(100*(1-last/first),2)if first>0 else None
  balanced.append(result)
for e in balanced:
 if e['state']in ('web','public','disabled')and e['mode']=='quiet':
  print(e['state'],*(e[p]for p in ('windows_each','repaired_1x_one_cpu_pct','optimized_2_one_cpu_pct','cpu_reduction_pct','repaired_1x_rss_kib','optimized_2_rss_kib','repaired_1x_anon_kib','optimized_2_anon_kib')))
def held(p):return sum(r['held_samples']for r in metrics if r['profile']==labels[p])
acc=dict(complete=observed==expected,planned=len(expected),finished=len(runs),completed_guests=sum(x['guest_complete']for x in runs),windows=len(metrics),samples=sum(x['samples']for x in metrics),successful_flow_probes=sum(x['probe_success']or 0 for x in runs),probes=sum(x['probes']or 0 for x in runs),qemu_min=min(qs),qemu_max=max(qs),qemu_median=statistics.median(qs),held_samples={labels[p]:held(p)for p in profiles},irregularities=notes,scope='Shared host run with unrelated test VMs present. All completed windows are included in matched groups, including any holds. Unfinished guests and holds remain visible. This is not the exclusive performance validation.')
print('shared host campaign',len(runs),len(notes),acc['held_samples'])
if not partial:
 table('concurrent-measurements',metrics);table('concurrent-performance',balanced);table('concurrent-runs',runs);save('concurrent-run-summary',acc)
