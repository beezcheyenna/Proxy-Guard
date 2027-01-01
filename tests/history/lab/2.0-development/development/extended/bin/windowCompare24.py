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



base=o/'concurrent24'
with (dest/'concurrent-runs.csv').open(encoding='utf-8-sig')as f:runs=list(csv.DictReader(f))
assert len(runs)==36 and len({r['run'] for r in runs})==36
def lines(f):return [json.loads(x)for x in f.read_bytes().splitlines()if x]
labels=dict(repaired_1x='ref1',previous_native='v7',optimized_2='v14')
groups=collections.defaultdict(dict)
for r in runs:
 p=r['profile'];slot=r['mode'];cpu=int(r['vcpus'])
 root=base/r['batch']/labels[p]/slot/r['run']
 assert sha(root/'manifest.json')==r['manifest_sha256']
 e=root/'evidence'
 mem={v['stage']:list(v['fields'].values())for v in lines(e/'resident.jsonl')}if slot=='quiet' and (e/'resident.jsonl').exists()else {}
 if not (e/'metrics.jsonl').exists():continue
 for v in lines(e/'metrics.jsonl'):
  tag=v['tag'];state=tag[:-1]
  key=(r['batch'],r['firmware'],slot,cpu,tag)
  rss=anon=None
  if tag in mem:
   rss=sum(q.get('Rss',q.get('VmRSS'))for q in mem[tag])
   anon=sum(q['RssAnon']for q in mem[tag])if all('RssAnon'in q for q in mem[tag])else None
  assert p not in groups[key]
  groups[key][p]=dict(batch=r['batch'],firmware=r['firmware'],mode=slot,vcpus=cpu,profile=p,run=r['run'],guest_finished=r['guest_complete']=='True',state=state,tag=tag,one_cpu_pct=v['pg'],rss_kib=rss,anon_kib=anon,held_samples=v['held'],unstable_count=len(v['unstable']),samples=v['samples'],seconds=v['seconds'])
allrows=[];matched=collections.defaultdict(list)
for key,data in groups.items():
 ok=set(data)==set(labels)
 for p,r in data.items():
  r['matched_in_all_three']=ok;allrows.append(r)
  if ok:matched[(r['mode'],r['vcpus'],r['state'])].append(r)
actual=read(dest/'concurrent-run-summary.json')
assert len(allrows)==actual['all_windows_including_incomplete_guests']and sum(r['samples']for r in allrows)==actual['all_samples_including_incomplete_guests']
rows=[]
for (mode,cpu,state),g in sorted(matched.items()):
 n=len(g)//3;assert len(g)==3*n
 v=dict(mode=mode,vcpus=cpu,state=state,windows_each=n)
 for p in labels:
  group=[x for x in g if x['profile']==p]
  assert len(group)==n
  for f in ('one_cpu_pct','rss_kib','anon_kib'):
   v[p+'_'+f]=round(statistics.mean(x[f]for x in group),4)if all(x[f]!=None for x in group)else None
  v[p+'_held_samples']=sum(x['held_samples']for x in group)
  v[p+'_windows_in_interrupted_guests']=sum(not x['guest_finished']for x in group)
  v[p+'_unstable_windows']=sum(x['unstable_count']>0 or x['held_samples']>0 for x in group)
 v['cpu_reduction_pct']=round(100*(1-v['optimized_2_one_cpu_pct']/v['repaired_1x_one_cpu_pct']),2)if v['repaired_1x_one_cpu_pct']>0 else None
 rows.append(v)
 if mode=='quiet'and state in ('web','public','disabled'):
  print(state,n,*[v[k]for k in ('repaired_1x_one_cpu_pct','optimized_2_one_cpu_pct','cpu_reduction_pct','repaired_1x_rss_kib','optimized_2_rss_kib','repaired_1x_anon_kib','optimized_2_anon_kib','repaired_1x_held_samples','optimized_2_held_samples')])
table('concurrent-matched-windows',allrows)
table('concurrent-by-window',rows)
save('concurrent-comparison-scope',dict(windows=len(allrows),matched_windows=sum(x['matched_in_all_three']for x in allrows),membership='One tag on one firmware in one batch at one CPU count. All three profiles must have recorded it. Includes partial guest data, holds and unstable windows. No repeats were used. Windows without a counterpart are identified in the ledger.',tag_order=['repaired_1x','previous_native','optimized_2'],other_tables='concurrent-performance contains only complete groups with all guests completed. concurrent-by-window includes measured windows from interrupted guests as well.'))
