if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,sys,statistics as st,collections as co,hashlib
def values(p):return list(map(json.loads,p.read_text().splitlines()))if p.exists() else []
def load(p):return json.loads(p.read_text())
def mean(v):return round(st.mean(v),3) if v else None
def med(v):return round(st.median(v),3) if v else None
def add(group,key,x):group.setdefault(key,[]).append(x)
matrix=[];lanes=[];ctrl=[];probe=[];events=[];manifest=[];listener=[];abort=[]
for m in sorted(P('artifacts/bench').glob('*/manifest.json')):
 o=load(m);d=m.parent/'evidence'
 if not o.get('stopped') or not (d/'end.log').exists():continue
 assert o['stopped'] and o['powered_off'] and o['kvm']['enabled'] and o['status']==0
 k=o['test'];fw=o['fw'];cpu=o['cpu'];identity=dict(id=o['id'],fw=fw,n=cpu,suite=k)
 manifest.append(dict(**identity,ok=o['ok'],failed=o.get('failure_phase')))
 if not o['ok']:
  abort.append(dict(**identity,phase=o.get('failure_phase'),tail=(m.parent/(o['failure_phase']+'.tail')).read_text()[-330:]))
 for z in values(d/'metrics.jsonl'):
  c=z['tag'].rstrip('01')
  names={p:round(sum(v),3)for p,v in z['p'].items()}
  matrix.append(dict(identity,group=c,pgmain=round(z['pg']-names.get('setup',0),3),parts=names,**z))
 if k in ('repeat','matrix'):
  for row in values(d/'stops.jsonl'):events.append(dict(identity,**row))
 if k in ('compare','lanes'):
  listen=values(d/'listener.jsonl')
  if listen:listener.append(dict(identity,events=listen,peer=len(values(d/'requests.jsonl'))))
  for row in values(d/'lanes.jsonl'):
   a=dict(row,targets=row.get('n'),**identity)
   if k=='compare':lanes.append(a)
   else:probe.append(a)
 if k=='cost':
  for row in values(d/'cmd.jsonl'):ctrl.append(dict(identity,**row))
def gset(rows,attr):return [r[attr] for r in rows]
def desc(rows):
 return dict(count=len(rows),pg=mean(gset(rows,'pgmain')),pct_vm=mean(gset(rows,'percent_vm')),procs=mean(gset(rows,'nproc')),rss_kib=mean(gset(rows,'rss')),parts={key:mean([r['parts'].get(key,0)for r in rows])for key in ['daemon','fast_watch','heartbeat_watch','supervisor','setup']},unstable=sum(bool(r['unstable']) for r in rows),holds=sum(r['held']for r in rows),errors=sum(r['samples']-r['ok']for r in rows if r['group'] in ('web','public','lite')))
reps=[r for r in matrix if r['suite']=='repeat' and r['tag'] not in ('disabled0','stopped0')]
summary={};detail={}
for fw in ['ow24','ow25']:
 for cpu in [1,2,4]:
  v={}
  for c in ('disabled','stopped','web','public','lite'):
   rows=[r for r in reps if r['fw']==fw and r['n']==cpu and r['group']==c]
   if rows:v[c]=desc(rows)
  if v:
   detail[fw+'-'+str(cpu)]=v
   print('PG one-core %',fw,cpu,' '.join(c+'='+str(v[c]['pg'])+'('+str(v[c]['errors'])+')'for c in v))
for c in ('disabled','stopped','web','public','lite'):
 rows=[r for r in reps if r['group']==c]
 if rows:summary[c]=desc(rows)
samples={}
for group in ['fast2','fast4','slow2','slow4','mixed','outage']:
 pairs={}
 for s in lanes:
  if s['tag']==group:pairs.setdefault((s['id'],s['trial']),{})[s['width']]=s
 usable=[rows for rows in pairs.values()if len(rows)==2 and all(x['good'] for x in rows.values())]
 if not usable:continue
 agg={};per={}
 for width in [1,2]:
  subset=[p[width] for p in usable]
  agg[width]=dict(med_ms=med([r['elapsed']*1000 for r in subset]),cpu_ms=mean([r['sub_cpu']*1000 for r in subset]),median_kib=med([r['peak_rss_kib'] for r in subset]),peak_kib=max(r['peak_rss_kib'] for r in subset))
  for n in [1,2,4]:
   r=[v for v in subset if v['n']==n]
   if r:per.setdefault(n,{})[width]=med([v['elapsed']*1000 for v in r])
 samples[group]=dict(pairs=len(usable),attempts=len(pairs),width=agg,per=per)
 print('replay',group,len(usable),'/',len(pairs),*[agg[k]['med_ms']for k in [1,2]],'ms',*[agg[k]['median_kib']for k in [1,2]],'KiB')
costs={}
for fw in ('ow24','ow25'):
 by={}
 for s in ctrl:
  if s['fw']==fw:add(by,s['k'],s)
 if by:
  costs[fw]={k:dict(ms=round(sum(x['cpu_ms']for x in v)/sum(len(x['codes'])for x in v),2),median_ms=med([t for x in v for t in x['wall_ms']]),codes=dict(co.Counter(z for x in v for z in x['codes'])))for k,v in by.items()}
  print('cost',fw,{k:v['ms']for k,v in costs[fw].items()})
print('guest results',dict(co.Counter((s['suite'],s['ok'])for s in manifest)))
print('stable first-trials',len(probe),sum(not q['good'] for q in probe),'settled',len(lanes),sum(not q['good']for q in lanes))
P('results.json').write_text(json.dumps(dict(bench=detail,overall=summary,groups=samples,costs=costs,stop_events=events,guests=manifest,failures=abort,listener=listener,measures=matrix,unexpected=[s for s in probe+lanes if not s['good']]),indent=2,ensure_ascii=False)+'\n')
