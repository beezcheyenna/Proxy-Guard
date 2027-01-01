if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,collections,hashlib
r=P('report')
def write(path,rows):
 if not rows:return
 with open(r/path,'w')as f:
  w=csv.DictWriter(f,fieldnames=rows[0],delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(rows)
def ms(n):return round(n/1e6,5)
allrows=[];collisions=[]
for row in csv.DictReader(open('report/exit-timings.tsv'),delimiter='\t'):
 p=P(row['file']);d=p.parent;tag=row['trial']
 t=d/(tag+'-timeline.tsv')
 m=json.loads(p.read_text())
 if not t.is_file():continue
 h=t.read_text().splitlines()
 main=int(h[0].split()[2])
 exit_time=min(m['exit_ns'],int(h[0].split()[6]));done=m['flush_ns']
 data=list(csv.DictReader(h[1:],delimiter=' '))
 subset=[v for v in data if int(v['tid'])!=main and exit_time<=int(v['start'])<done]
 waits=[v for v in subset if v['state']=='D' and v['call']=='44']
 wf=[v for v in waits if v['wchan']=='nf_tables_trans_destroy_flush_work']
 blocked=d/('blocked-%d.tsv'%m['pid'])
 if row['group']=='blocktime':assert blocked.exists()
 trace_info={k:row[k] for k in ('version','id','trial','group','stop_ms','last_tx_ms')}
 if blocked.exists():
  for v in csv.DictReader(open(blocked),delimiter='\t'):
   collisions.append(dict(**trace_info,from_exit_ms=ms(int(v['time'])-exit_time),pre_notify=int(v['time'])<done,process=v['comm'],syscall=v['call'],wchan=v['wait']))
 allrows.append(dict(**trace_info,samples=len(subset),send_blocked=len(waits),cleanup_wait=len(wf),first_start_ms=ms(int(wf[0]['start'])-exit_time)if wf else '',last_start_ms=ms(int(wf[-1]['start'])-exit_time)if wf else '',notify_ms=ms(done-exit_time)))
write('kernel-observations.tsv',allrows);write('concurrent-waits.tsv',collisions)
print('timelines',len(allrows),'held in send and cleanup sampled',sum(v['cleanup_wait']>0 for v in allrows))
print('other wait samples',collections.Counter((e['process'],e['syscall'],e['wchan'])for e in collisions if e['pre_notify']).most_common(8))
for v in allrows:
 if float(v['stop_ms'])>40:print(v)
