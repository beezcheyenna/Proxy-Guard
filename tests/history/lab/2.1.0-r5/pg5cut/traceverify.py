if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,collections,math,statistics
rows=list(csv.DictReader(open('proof/retest.tsv'),delimiter='\t'))
out=open('proof/thread.tsv','w')
header='vm script trial step_tid exact_trace_samples wait_in_close at_close_start at_close_end submit ack send_return stage_after_ack worker_context wait_before wait_high recent_mark'.split()
print(*header,sep='\t',file=out)
allrec=[]
for r in rows:
 if r['code']=='stock' or int(r['events'])!=1:continue
 d=next(P('vm/runs').glob('*'+r['vm']+'/*/evidence'))
 f=d/(r['trial']+'-timeline.tsv'); t=json.loads((d/(r['trial']+'-measure.json')).read_text())['kill_ns']
 if not f.exists():continue
 values=[]
 for z in csv.DictReader(f.read_text().splitlines()[1:],delimiter=' '):
  if z['tid']!=r['step_tid']:continue
  a=round((int(z['start'])-t)/1e6,6);b=round((int(z['end'])-t)/1e6,6)
  values.append((a,b,z['state'],z['call'],z['wchan'],int(z['wait'])/1e6))
 close=[k for k in values if k[0]>0 and k[2:5]==('D','3','__flush_work')]
 first=close[0][0] if close else None
 end=close[0][1] if close else None
 after=1 if first!=None and r['step_ack'] and float(r['step_ack'])<=first else 0
 context=[k for k in values if k[0] <float(r['step_trigger']) and k[0]>-12]
 prev=[v[5]for v in values if v[0]<0]
 new=[v[5]for v in values if 0<=v[0]<float(r['step_trigger'])+2]
 rec=(r['vm'],r['script'],r['trial'],r['step_tid'],len(values),len(close),first,end,r['step_send0'],r['step_ack'],r['step_send1'],after,len(context),prev[-1] if prev else None,max(new) if new else None,r['exit_flag'])
 print(*rec,sep='\t',file=out)
 allrec.append(rec)
print('workers',len(allrec),'sampled',sum(z[4]>0 for z in allrec),'close',sum(z[5]>0 for z in allrec),'after ack',sum(z[11] for z in allrec))

