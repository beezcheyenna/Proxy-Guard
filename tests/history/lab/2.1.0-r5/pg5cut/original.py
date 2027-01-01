if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,csv
s=P('aggregate.py').read_text()
exec(s[:s.index('cases=[]')])
prev=P(os.environ['OLD']); old=P(os.environ['W'])/'raw'
files=[]; items={}; checks={line.split('  ',1)[1].removeprefix('./'):line.split('  ',1)[0] for line in (prev/'logs/runs.sha256').read_text().splitlines()}
for r in csv.DictReader((prev/'report/r5-all-cutoffs.tsv').open(),delimiter='\t'):
 if float(r['firstmiss'])<=40:continue
 d=next((old/r['g']/'runs').glob('*'+r['id']+'/'+r['fw']+'/evidence'))
 f=d/(r['label']+'-measure.json');files.append(f)
 assert r['hash']==sha(f)==checks[str(f.relative_to(old))]
 items[r['hash']]=r
assert len(files)==5
orig=list(summarize_raw(files))
oldlist=[]
for r in orig:
 v=items[r['hash']]
 assert r['last_pass']==float(v['lastok']) and r['cutoff']==float(v['firstmiss'])
 d=next((old/v['g']/'runs').glob('*'+r['vm']+'/'+r['fw']+'/evidence'))
 m=load(d/(r['trial']+'-measure.json'));t=m['kill_ns'];tl=d/(r['trial']+'-timeline.tsv')
 r['trace']=tl.exists()
 r['timeline_sha']=sha(tl) if tl.exists() else None
 r['near_close']=None
 r['trace_thread']=None
 r['close_end']=None
 r['early_seen']=None
 if tl.exists():
  with tl.open() as g:
   head=g.readline().split(); main=head[2]
   for z in csv.DictReader(g,delimiter=' '):
    if z['tid']==main or int(z['start'])<t:continue
    if z['state']=='D' and z['call']=='3' and z['wchan']=='__flush_work':
     r['trace_thread']=z['tid'];r['near_close']=delta(int(z['start'])-t);r['close_end']=delta(int(z['end'])-t);break
 r['unlocked_after_cutoff']=round(r['external_unlock']-r['cutoff'],4) if r['external_unlock'] else None
 for fname in ['after.jsonl','cpu.jsonl','contention.jsonl',r['trial']+'-timeline.tsv',r['trial']+'-measure.json','pretrial.jsonl','watch.jsonl']:
  p=d/fname
  if p.exists():
   key=str(p.relative_to(old));assert sha(p)==checks[key]
   oldlist.append((key,sha(p)))
 print(r['vm'],r['trial'],r['result'],r['last_pidfd_unready'],r['pidfd'],r['notify'],r['near_close'],r['close_end'],r['unlocked_after_cutoff'],r['trigger_hint'])
table('original.tsv',orig)
(out/'original.sha256').write_text(''.join(h+'  '+p+'\n' for p,h in sorted(set(oldlist))))

