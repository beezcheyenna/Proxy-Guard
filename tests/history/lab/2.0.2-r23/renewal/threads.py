if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json
from collections import defaultdict,Counter
root=P(__file__).resolve().parent
raw=list(csv.DictReader((root/'timings.tsv').open(),delimiter='\t'))
summary=[]
for z in raw:
 if not int(z['sampled']):continue
 f=root.parent/z['file']
 m=json.loads(f.read_text());e=m['exit_ns'];t=m['flush_ns']
 trial=f.name.split('-measure')[0]
 path=f.parent/(trial+'-timeline.tsv')
 head,*rest=path.read_text().splitlines()
 wd,tar,pf=map(int,head.split()[2::2])
 assert tar==m['pid'] and pf>0
 entries=defaultdict(list)
 for a in csv.DictReader(rest,delimiter=' '):
  for field in ('start','end','tid','cpu','oncpu','wait','times','call'):a[field]=int(a[field])
  entries[a['tid']].append(a)
 base=min(e,pf)
 def ms(x):return round(x/1e6,5)
 cutoff=max(p['first_missing_tx'] for p in m['paths'].values())
 lasttx=max(p['last_tx'] for p in m['paths'].values())
 for tid,data in entries.items():
  prev=[x for x in data if x['end']<=base]
  during=[x for x in data if base<=x['start']<=t]
  current=[x for x in data if base<=x['start']<=t+2000000]
  if not prev or not current:continue
  a,b=prev[-1],current[-1]
  seg=[a]+current
  seq=[(i['state'],i['call'],i['wchan']) for i in during]
  delta=b['wait']-a['wait']
  summary.append(dict(case=z['case'],trial=trial,role=z['role'],jobs=z['jobs'],thread='main' if tid==wd else 'worker',tid=tid,stop_ms=z['exit_to_stop_ms'],observer_diff_ms=ms(pf-e),last_forward_ms=ms(lasttx-base),next_drop_ms=ms(cutoff-base),window_start_ms=ms(a['start']-base),window_end_ms=ms(b['end']-base),runnable_wait_ms=ms(delta),cpu_ms=ms(b['oncpu']-a['oncpu']),states_before=str(a['state'])+'-'+str(a['call']),samples=len(during),states=' '.join('%s/%d/%s=%s'%(*k,n) for k,n in Counter(seq).items()),max_gap_ms=ms(max(v['end']-u['end'] for u,v in zip(seg,seg[1:])))))
if summary:
 with (root/'threads.tsv').open('w') as out:
  wr=csv.DictWriter(out,fieldnames=summary[0],delimiter='\t',lineterminator='\n');wr.writeheader();wr.writerows(summary)
 print('trace samples',len([z for z in raw if int(z['sampled'])]),'readable windows',len(summary))
 for row in sorted(summary,key=lambda x:-float(x['stop_ms']))[:16]:
  print(row['case'][:17],row['trial'],row['jobs'],row['thread'],row['stop_ms'],'ms, waiting',row['runnable_wait_ms'],'cpu',row['cpu_ms'],'states',row['states'][:85],'maxgap',row['max_gap_ms'])
