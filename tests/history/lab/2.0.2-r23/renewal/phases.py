if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,json,statistics
from pathlib import Path
root=Path(__file__).resolve().parent
out=[]
for row in csv.DictReader((root/'timings.tsv').open(),delimiter='\t'):
 if row['sampled']=='0':continue
 f=root.parent/row['file'];trial=f.name.split('-measure')[0]
 doc=json.loads(f.read_text())
 e=doc['exit_ns']
 ms=lambda t:round((t-e)/1e6,5)
 t=f.parent/(trial+'-timeline.tsv');r=t.read_text().splitlines()
 watcher=int(r[0].split()[2]);observer=int(r[0].split()[6]); rec=list(csv.DictReader(r[1:],delimiter=' '))
 for a in rec:
  for k in ('start','end','tid','call','wait','oncpu'):a[k]=int(a[k])
 changes=f.parent/(trial+'-updates.tsv')
 updates=[]
 if changes.exists():
  for line in changes.read_text().splitlines():
   stamp,op,seq=line.split();updates.append([ms(int(stamp)),op,seq])
 adds=[v[0] for v in updates if v[1]=='add']
 dels=[v[0] for v in updates if v[1]=='del']
 mt=[x for x in rec if x['tid']==watcher]
 helper=[x for x in rec if x['tid']!=watcher]
 before=[x for x in helper if x['end']<=e]; after=[x for x in helper if x['start']>e]
 pre=[x for x in mt if x['end']<e]
 latest=pre[-1] if pre else None
 was_waiting=bool(latest and latest['state']=='D' and latest['call']==3)
 lo=None;hi=None;count=0;wchan=''
 if was_waiting:
  i=mt.index(latest)
  while i>0 and mt[i-1]['state']=='D' and mt[i-1]['call']==3:i-=1
  lo=ms(mt[i]['start']);a=i
  while i+1<len(mt) and mt[i+1]['state']=='D' and mt[i+1]['call']==3:i+=1
  hi=ms(mt[i]['end']);count=i-a+1;wchan=mt[i]['wchan']
 def info(x):return (str(x['tid'])+'@'+str(ms(x['start'])))if x else ''
 out.append(dict(group=row['group'],fw=row['fw'],trial=trial,case=f.parent.name,ms=row['exit_to_stop_ms'],jobs=row['jobs'],second_observer_ms=ms(observer),last_worker_pre=info(before[-1] if before else None),first_worker_post=info(after[0] if after else None),
             close_from=lo,close_to=hi,close_samples=count,wchan=wchan,renew_notice=adds[-1]if adds else None,withdraw_notice=dels[-1]if dels else None,events=' '.join(f'{op}@{at}'for at,op,seq in updates)))
with (root/'phases.tsv').open('w')as f:
 w=csv.DictWriter(f,fieldnames=list(out[0]),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(out)
for x in out:
 if x['close_samples']or float(x['ms'])>=10 or x['renew_notice']!=None:
  print(x['group'],x['fw'],x['trial'],x['jobs'],x['ms'],'close',x['close_from'],x['close_to'],x['wchan'],'workers',x['last_worker_pre'],x['first_worker_post'],'change',x['events'])
