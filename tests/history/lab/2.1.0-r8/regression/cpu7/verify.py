if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,statistics,math,os,hashlib,sys
from collections import defaultdict,Counter
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def rows(f):return list(map(json.loads,f.read_text().splitlines()))
def tab(name,x):
 if not x:return
 with (P('report')/(name+'.tsv')).open('w')as f:
  w=csv.DictWriter(f,fieldnames=x[0].keys(),delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(x)
save=[];groups=defaultdict(list);full='--final'in sys.argv;seen=Counter()
q=P(os.environ['W'])/'raw'
for group in ('comparison','cpu7'):
 for e in (q/group/'runs').glob('*/case.json'):
  c=json.loads(e.read_text())
  if c['result']!='executed':continue
  prefix=e.parent.name[-8:];v=c['variant'];fw=c['fw'];cl=c['client']
  d=e.parent/fw/'evidence';a=c[fw]['command']
  assert c['ipk']==sha(next((P('candidate') if v.endswith('r8') else P(os.environ['R7'])/'candidate').glob('*.ipk')))
  assert c['verified'] and c['cores']==3 and a[a.index('-smp')+1]=='3'
  assert c['kit']['guest/measure.py']==sha(P('vm')/c['script']/'client/measure.py')
  assert c['kit']['guest/bench']==sha(P('comparison/meter2'))
  base=rows(d/'overhead.jsonl');sched={x['label']:x for x in rows(d/'scheduler.jsonl')}
  load=rows(d/'cpuload.jsonl');seen[(v,cl,group)]+=1
  assert len(load)==(1 if group=='comparison' else 4)
  assert len(base)==len(load)+1 and len({b['label'] for b in base})==len(base)
  assert len({(b['core'],b['watcher']) for b in base})==1
  for i,b in enumerate(base):
   phase='idle' if not i else 'loaded'
   label=b['label'];s=sched[label]
   assert label.startswith(phase) and s['process']==b['watcher']
   assert s['first'] and s['last'] and all(t[1:]==[0,0,0] for t in s['first']+s['last'])
   assert b['gate'] and b['samples']==b['stable']==401 and b['span_ns']>39900000000 and (not i or s['busy']>95)
   subs=json.loads((d/('cpu-'+label+'.json')).read_text())
   assert len(subs)==401 and not any(x['holding'] or x['trip']!=subs[0]['trip'] or x['watch']['managers']<1 or x['watch']['cores']<1 for x in subs)
   if i:
    jobs=load[i-1]
    assert jobs['jobs']==len(jobs['info'])==6 and jobs.get('phase',i)==i
    for ob in jobs['info']:
     begin,finish,used,done=ob.split()
     assert done=='True' and float(used)>0 and float(begin)<subs[0]['t']/1e9<subs[-1]['t']/1e9<float(finish)
   pct=b['cpu_ns']/b['span_ns']*100;assert abs(pct-b['percent'])<1e-6
   main=b.get('main_ns')
   other=(b['cpu_ns']-main)/b['span_ns']*100 if main else ''
   item=dict(version=v,fw=fw,client=cl,group=group,vm=prefix,phase=phase,window=i,duration=b['span_ns']/1e9,cpu=round(pct,6),busy=round(s['busy'],5),sampled_worker=round(b['thread_observed_percent'],6),minus_main=round(other,6)if main else '',cpu_ns=b['cpu_ns'],span_ns=b['span_ns'],n=b['samples'],normal=True)
   save.append(item);groups[(cl,phase,v)].append(item)
tab('cpu-windows',save)
def mean(a):return round(sum(x['cpu_ns'] for x in a)*100/sum(x['span_ns'] for x in a),5)
tot=[]
for (cl,ph,v),it in sorted(groups.items()):
 base=[x for x in it if x['group']=='comparison'];ext=[x for x in it if x['group']=='cpu7']
 if full:
  assert len(base)==2 and len(ext)==(4 if ph=='loaded' else 1) and len({x['vm']for x in it})==3
 row=dict(client=cl,phase=ph,version=v,windows=len(it),samples=sum(x['n'] for x in it),seconds=round(sum(x['duration'] for x in it),3),cpu=mean(it),minimum=round(min(x['cpu']for x in it),4),maximum=round(max(x['cpu'] for x in it),4),compare=mean(base) if base else '',supplement=mean(ext)if ext else '',worker=round(statistics.mean(x['minus_main']for x in ext),5)if ext else '')
 tot.append(row);print(cl,ph,v,row['windows'],row['cpu'],row['minimum'],row['maximum'],row['worker'])
if full:assert len(tot)==8 and len(save)==36
tab('cpu-overall',tot)
