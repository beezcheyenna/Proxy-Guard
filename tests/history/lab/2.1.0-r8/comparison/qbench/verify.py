if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,csv,math,statistics as S
from collections import Counter
exec(P('net/validate.py').read_text().split('def info(p):')[0])
def dump(name,a):
 if a:
  with P('qbench/'+name+'.tsv').open('w')as f:
   w=csv.DictWriter(f,fieldnames=list(a[0].keys()),delimiter='\t')
   w.writeheader();w.writerows(a)
raw=[];summary=[];passed=[];missed=[]
for p in sorted(P('qbench/runs').glob('*/case.json')):
 c=js(p);seed=c['seed']
 if c['result']=='in-progress':
  assert not final;continue
 q=p.parent/'ow24';d=q/'evidence'
 if c['result']!='executed':
  print('failed',p.name,c['error']);missed.append(seed);continue
 key=sealed(p,c)
 assert c['verified'] and c['ipk']==hashes[seed] and '24.10.8'in(q/'base.txt').read_text()and '6.6.144'in(q/'base.txt').read_text()
 for v in '78':
  f=js(builds[v]/'files.json')['luci-app-proxy-guard']['files']
  h=next(h for name,h in f.items()if name.endswith('/proxy_guard_native.so'))
  assert c['kit']['lib'+v+'.so']==h and c['kit']['query'+v]==sha(P('qbench/query'+v))
  if seed==v:assert h in (q/'native-hash.txt').read_text()
 assert c['meter']==sha(P('qbench/execute'))and 'all blocks ok' in(d/'err.txt').read_text()
 rr=read(d/'log.txt',' ')
 assert len(rr)==640
 order='78878778' if seed=='7'else '87787887'
 paid=set()
 for a in rr:
  z={k:int(value)for k,value in a.items()}
  k=z['block'];n=z['reads'];j=z['run']
  assert 0<=k<8 and n in [0,1,2,4] and j in range(20)
  assert z['version']==int(order[k]) and z['load']==(6 if k<4 else 0)
  assert (k,n,j)not in paid;paid.add((k,n,j))
  assert min(z['net_ns'],z['fork_parent_ns'],z['fork_child_ns'],z['wall_ns'])>=0
  raw.append(dict(vm=key,seed=seed,**z,query_ms=ms(z['net_ns']),fork_ms=ms(z['fork_parent_ns']+z['fork_child_ns']),wall_ms=ms(z['wall_ns'])))
 passed.append(seed)
for load in [0,6]:
 for count in (0,1,2,4):
  for v in [7,8]:
   group=[z for z in raw if z['load']==load and z['reads']==count and z['version']==v]
   if not group:continue
   if final:assert len(group)==80
   a=dict(load=load,reads=count,version=v,n=len(group))
   for k in ('fork_ms','query_ms','wall_ms'):
    x=[z[k] for z in group]
    a[k+'_median']=round(S.median(x),6);a[k+'_mean']=round(S.mean(x),6);a[k+'_p95']=pc(x)
   summary.append(a)
   print(load,count,v,len(group),a['fork_ms_median'],a['fork_ms_mean'],a['query_ms_median'],a['wall_ms_median'])
dump('fixed',raw);dump('summary',summary)
if final:assert sorted(passed)==['7','8'] and len(raw)==1280
