if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,csv,math,statistics as S
from collections import Counter
exec(P('net/validate.py').read_text().split('def info(p):')[0])
def dump(name,rows):
 if not rows:return
 with P('offsets/'+name+'.tsv').open('w')as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(rows)
groups=['keep','query_now','route_now','writer_now','query_40','query_120','fresh_at_120','no_write_120']
orig=[];runs=[];out=[]
for p in sorted(P('offsets/runs').glob('*/case.json')):
 c=js(p)
 if c['result']=='in-progress':
  assert not final;continue
 if c['result']!='executed':
  print('failure',p,c.get('error'));continue
 key=sealed(p,c);q=p.parent/'ow24';d=q/'evidence';seed=c['seed']
 assert c['verified'] and c['meter']==sha(P('offsets/revoke')) and '24.10.8' in (q/'base.txt').read_text() and '6.6.144' in (q/'base.txt').read_text()
 rows=read(d/'log.txt',' ');assert len(rows)==128
 assert len({(z['cycle'],z['kind'])for z in rows})==128
 for row in rows:
  x={k:int(v)for k,v in row.items()}
  k=x['kind'];assert x['nice']==0 and x['jobs']==6 and x['delay']in(500,1500)
  assert x['grant_end']<=x['origin']<=x['send_start']<=x['send_end']
  if k==7:assert x['other_send_start']==x['other_send_end']==0
  else: assert x['grant_end']<=x['other_send_start']<=x['other_send_end']<=x['origin']
  if k==4:assert x['origin']-x['other_send_end']>=39900000
  if k==5:assert x['origin']-x['other_send_end']>=119900000
  if k in (6,7):assert x['origin']-x['grant_end']>=119900000
  if k:assert x['origin']<=x['close_start']<=x['close_end']
  else:assert x['close_start']==x['close_end']==0
  orig.append(dict(vm=key,seed=seed,mode=groups[k],**x,send_ms=ms(x['send_end']-x['send_start']),cpu_ms=ms(x['cpu']),sched_ms=ms(x['schedwait']),close_ms=ms(x['close_end']-x['close_start']),cleanup_ms=ms(x['ack_and_close']),lag_ms=ms(x['send_start']-x['origin']),overlap=ms(max(0,min(x['close_end'],x['send_end'])-max(x['close_start'],x['send_start'])))))
 runs.append(seed)
for g in groups:
 b=[x for x in orig if x['mode']==g]
 if not b:continue
 if final:assert len(b)==32
 u=dict(mode=g,n=len(b),late=sum(t['send_ms']>40 for t in b),over5=sum(t['overlap']>5 for t in b))
 for k in ['send_ms','cpu_ms','sched_ms','close_ms','lag_ms']:
  z=[t[k]for t in b]
  u[k+'_median']=round(S.median(z),6);u[k+'_p95']=pc(z);u[k+'_max']=max(z)
 print(g,len(b),u['late'],u['send_ms_median'],u['send_ms_max'],u['close_ms_median'],u['cpu_ms_median'],u['over5'])
 out.append(u)
dump('raw',orig);dump('summary',out)
if final: assert len(orig)==256 and sorted(runs)==['0','4']
