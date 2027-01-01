if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,sys,os,json,hashlib,statistics,math
from collections import defaultdict
r=P('report')
def write(filename,rows):
 if not rows:return
 with open(r/filename,'w')as f:
  out=csv.DictWriter(f,fieldnames=rows[0],delimiter='\t',lineterminator='\n');out.writeheader();out.writerows(rows)
def ms(n):return round(n/1e6,6)
rows=[];prev=[];lrg=[];stats=[]
for folder,revision in [(P(os.environ['R2']),'2.1.0-r2'),(P('.'),'2.1.0-r3')]:
 for row in csv.DictReader(open(folder/r/'exit-timings.tsv'),delimiter='\t'):
  if row['version']!=revision:continue
  measured=folder/row['file'];m=json.loads(measured.read_text())
  moment=m['exit_ns']
  trace=measured.with_name(row['trial']+'-timeline.tsv')
  if trace.is_file():moment=min(moment,int(trace.read_text().splitlines()[0].split()[6]))
  signal=m['kill_ns']
  p=m['paths']
  last=ms(max(q['last_tx'] for q in p.values())-moment)
  stop=ms(max(q['first_missing_tx'] for q in p.values())-moment)
  assert last==float(row['last_tx_ms']) and stop==float(row['stop_ms'])
  fields={k:row[k] for k in ('version','group','fw','client','id','trial','target')}
  fields.update(stop_ms=stop,last_tx_ms=last,signal_ms=ms(stop*1e6+moment-signal),exit_observed_ms=ms(moment-signal),last_live_bound_ms=ms(max(q['first_missing_tx'] for q in p.values())-m['last_live_ns']),nft_notification_ms=ms(m['flush_ns']-moment),maxgap_ms=ms(m['maxgap_ns']),holes=sum(q['holes'] for q in p.values()),raw_sha256=hashlib.sha256(measured.read_bytes()).hexdigest())
  if stop>=40:
   for name,s in p.items():lrg.append(dict(**fields,path=name,prev_tx=ms(s['last_tx']-moment),next_tx=ms(s['first_missing_tx']-moment),gap_ms=ms(s['first_missing_tx']-s['last_tx'])))
   print('>=40',revision,row['id'],row['trial'],'stop',stop,'last',last,'gap',fields['maxgap_ms'])
  if folder==P('.'):rows.append(fields)
  else:prev.append(fields)
for key in ('stop_ms','last_tx_ms','signal_ms','exit_observed_ms','last_live_bound_ms','nft_notification_ms','maxgap_ms'):
 for group in ('all','manager','core'):
  a=sorted(q[key] for q in rows if group in ('all',q['target']))
  if not a:continue
  stats.append(dict(key=key,group=group,n=len(a),median=round(statistics.median(a),3),p95=round(a[math.ceil(.95*len(a))-1],3),peak=round(max(a),3),gt40=sum(v>40 for v in a)))
  if group=='all':print(*stats[-1].values())
write('r3-intervals.tsv',rows);write('r3-interval-stats.tsv',stats);write('all-over40.tsv',lrg);write('r2-intermediate.tsv',prev)
if '--final' in sys.argv:
 assert len(rows)==190 and len({d['raw_sha256']for d in rows})==190
 assert all(v['last_tx_ms']<v['stop_ms'] for v in rows)
