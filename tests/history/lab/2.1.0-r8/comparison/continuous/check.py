if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,csv,statistics as S,math,os,sys
from pathlib import Path as P
exec(P('net/validate.py').read_text().split('def info(p):')[0])
def out(f,rows):
 if not rows:return
 with (P('continuous')/(f+'.tsv')).open('w') as s:
  w=csv.DictWriter(s,fieldnames=list(rows[0]),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(rows)
table=[];extra=[];summary=[];runs=[]
for p in sorted(P('continuous/runs').glob('*/case.json')):
 c=js(p);label=c['label'];version=label[-1];k=p.parent.name[-8:]
 if c['result']=='in-progress':
  assert not final;continue
 assert sealed(p,c)==k
 q=p.parent/'ow24';d=q/'evidence'
 assert hashes[version]==c['ipk'] and c['variant']=='2.1.0-r'+version
 runs.append(dict(id=k,label=label,result=c['result'],sha256=sha(p),ipk=c['ipk'],boot=c['ow24']['started'],end=c['ow24']['stopped']))
 if c['result']!='executed':
  print('ERR',label,c['error']);continue
 assert c['verified'] and c['fw']=='ow24'and c['client']=='p2s'and '24.10.8'in(q/'base.txt').read_text()
 for f,h in c['kit'].items():
  if f.startswith('guest/'):assert h==sha(P('vm/continuous/client')/P(f).name)
 for fn in ['proxy_guard_observe.so','proxy_guard_native.so','proxy-guard-core']:
  assert next(h for f,h in js(builds[version]/'files.json')['luci-app-proxy-guard']['files'].items()if f.endswith('/'+fn))in(q/(fn+'.txt')).read_text()
 assert not lines(d/'runner_issue.jsonl')
 raw={(x['role'],x['tag']):x for x in lines(d/'runner.jsonl')}
 sched={x['label']:x for x in lines(d/'scheduler.jsonl')};load={x['phase']:x for x in lines(d/'cpuload.jsonl')}
 assert set(sched)==set(load)=={'renew','keep','close'}
 for x in lines(d/'overhead.jsonl'):
  ph=x['label'];sc=sched[ph];ld=load[ph]
  cpu=js(d/f'cpu-{ph}.json');a0,b0=cpu[0]['t'],cpu[-1]['t']
  assert len(cpu)==x['stable']==x['samples']==401 and x['span_ns']>=39900000000 and x['gate']
  assert all(not z['holding'] and z['trip']==cpu[0]['trip']and min(z['watch']['managers'],z['watch']['cores'])>0 for z in cpu)
  assert all(row[1:]==[0,0,0]for row in sc['first']+sc['last'])and sc['busy']>95
  assert ld['jobs']==6==len(ld['info'])
  for line in ld['info']:
   a,b,tm,val=line.split();assert val=='True'and float(tm)>0 and float(a)<a0*1e-9<b0*1e-9<float(b)
  sigs=[list(map(int,l.split())) for l in (d/(ph+'.signals')).read_text().splitlines()]
  assert len(sigs)==168 and sigs[0][1]<a0<b0<sigs[-1][1]
  sigs=[v for v in sigs if a0<=v[1]<=b0]
  assert len(sigs)>=156 and sum(v[4]for v in sigs)>0
  if ph=='close':assert all(v[3]>v[2]for v in sigs)
  else:
   # Consecutive clock_gettime calls can differ even without close.
   assert all(v[3]>=v[2]for v in sigs)and S.median(v[3]-v[2]for v in sigs)<100000
   assert c['kit']['guest/pressure']==sha(P('vm/continuous/client/pressure'))
  if ph=='renew':assert all(v[1]==v[2]for v in sigs)
  else:assert all(v[1]<v[2]for v in sigs)
  row=dict(label=label,id=k,version=version,phase=ph,seconds=x['span_ns']/1e9,busy=round(sc['busy'],4),watch=round(x['percent'],6),samples=401,renew=sum(v[4]for v in sigs),writes=len(sigs)if ph!='renew'else 0,close_max=ms(max(v[3]-v[2]for v in sigs)))
  for role in ('daemon','heartbeat_watch','fast_watch','supervisor'):
   a,b=(raw[role,ph+'-'+j]for j in ('first','last'))
   assert a['nice']==b['nice']==0 and a['pid']==b['pid']and a['started']==b['started'] and a['stamp']<=a0<b0<=b['stamp']
   elapsed=b['stamp']-a['stamp'];owner=100*(b['self_ns']-a['self_ns'])/elapsed;child=100*(b['children']-a['children'])*1e9/(a['hz']*elapsed)
   assert min(child,owner)>=0
   row[role]=round(owner+child,6)
   x0={f[2]for f in a['sockets']};x1={f[2]for f in b['sockets']}
   assert all(int(f[1],8)&os.O_CLOEXEC for r in [a,b] for f in r['sockets'])
   extra.append(dict(label=label,id=k,phase=ph,role=role,owner=round(owner,6),children=round(child,6),before=len(x0),after=len(x1),same=len(x0&x1),nice=a['nice']))
  row['total']=round(sum(row[k]for k in ('daemon','heartbeat_watch','fast_watch','supervisor')),6)
  table.append(row)
for ver in '78':
 for ph in ('renew','keep','close'):
  r=[x for x in table if x['version']==ver and x['phase']==ph]
  if final:assert len(r)==6 and len(runs)==12
  if not r:continue
  h=dict(version=ver,phase=ph,windows=len(r),seconds=round(sum(x['seconds']for x in r),4),samples=sum(x['samples']for x in r),renew=sum(x['renew']for x in r),writes=sum(x['writes']for x in r))
  for k in ('busy','watch','daemon','heartbeat_watch','supervisor','total'):h[k]=round(S.mean(x[k]for x in r),5)
  print(h);summary.append(h)
out('cpu',table);out('summary',summary);out('roles',extra);out('inventory',runs)
