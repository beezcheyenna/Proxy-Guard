if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import time,sys,json,statistics,collections
for stage in sys.argv[1:]:
 f=P('host/'+stage+'.jsonl')
 rows=[json.loads(z) for z in f.open()if z.rstrip().endswith('}')]
 if not rows:continue
 def per(x):return sorted(x)[min(len(x)-1,int(len(x)*.95))] if x else 0
 active=[];sked=collections.defaultdict(list)
 for a,b in zip(rows,rows[1:]):
  x,y=([int(u)for u in t['cpu'][0].split()[1:9]]for t in (a,b))
  diff=[i-j for i,j in zip(y,x)]
  load=(1-(diff[3]+diff[4])/max(1,sum(diff)))*100
  active.append(load)
  for pid,l in b['threads'].items():
   if pid not in a['threads']:continue
   prev={o[0]:o[2] for o in a['threads'][pid]}
   for n,c,d,_ in l:
    if n not in prev or not prev[n] or not d:continue
    delay=(int(d.split()[1])-int(prev[n].split()[1]))/1e6
    sked[(pid,n)].append(delay)
 ds={'samples':len(rows),'duration':round(rows[-1]['t']-rows[0]['t'],2),'concurrent_vms':dict(collections.Counter(len(r['qemu']) for r in rows)),'pid_set':sorted(set(x for r in rows for x in r['qemu'])),'host_busy_percent':{'mean':round(statistics.mean(active),2),'p95':round(per(active),2),'max':round(max(active),2)},'max_sample_gap':round(max(v['t']-u['t']for u,v in zip(rows,rows[1:])),3),'qemu_peak_thread_queue_wait_ms_per_interval':{str(pid):round(max(max(v) for (p,n),v in sked.items() if p==pid),3)for pid in {k[0]for k in sked}}}
 print(stage,ds)
 (P('analysis')/(stage+'-host.json')).write_text(json.dumps(ds,indent=1)+chr(10))
