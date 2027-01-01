if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import math,csv,statistics as S,json,sys,os,hashlib
from pathlib import Path as P
from collections import defaultdict,Counter
whole='--final'in sys.argv
def r(f):return list(csv.DictReader(f.open(),delimiter='\t')) if f.is_file() else []
def st(v):return round(v,6)
def w(name,a):
 if not a:return
 with P('analysis/'+name+'.tsv').open('w')as h:
  z=csv.DictWriter(h,fieldnames=list(a[0]),delimiter='\t',lineterminator='\n')
  z.writeheader();z.writerows(a)
def pc(x,p=.95):return sorted(x)[math.ceil(len(x)*p)-1]
def agg(z,k):return [float(t[k])for t in z]
def put_summary(out,key,b):
 if not b:return
 for v in '78':
  x=[t for t in b if t['version']==v]
  if not x:continue
  his=agg(x,'hi');ms=agg(x,'lo')
  tmax=max(x,key=lambda t:float(t['hi']));m0=[e for e in x if e['close_ms']];mm=agg(m0,'close_ms')
  result=dict(group=key,rev=v,n=len(x),within=sum(t['status']=='ok'for t in x),late=sum(t['status']=='late'for t in x),gap=sum(t['status']=='gap'for t in x),low=st(S.mean(ms)),high=st(S.mean(his)),median=st(S.median(his)),p95=pc(his),max_lo=tmax['lo'],max_hi=tmax['hi'],worst=tmax['label']+'/'+tmax['trial'],close=st(S.mean(mm)) if mm else '',close95=pc(mm)if mm else '',corr=st(S.correlation(agg(m0,'close_end'),agg(m0,'hi'))) if len(mm)>2 else '',D5=sum(float(e['dspan'])>=5 for e in x),overlap5=sum(float(e['during']or 0)>=5 for e in x),post_pidfd_late=sum(t['afterstatus']=='late'for t in x),after95=pc(agg(x,'afterhi')))
  out.append(result)
  print(key,v,len(x),result['within'],result['late'],result['gap'],*(round(result[k],3)for k in ('high','median','p95')),result['max_lo'],result['max_hi'],result['close'],result['corr'],result['overlap5'])
P('analysis').mkdir(exist_ok=True)
obs=r(P('net/report/cases.tsv'))
old=r(P(os.environ['R8'])/'net/report/cases.tsv')
imm=lambda x:[v for v in x if v['mode'] in ['write_close','write_query_close']]
summ=[]
put_summary(summ,'prior',imm(old))
for k in ('cross','shift'):put_summary(summ,k,imm([v for v in obs if v['script']==k]))
put_summary(summ,'immediate',imm(obs))
put_summary(summ,'defer',[v for v in obs if v['mode'].startswith('delayed_')])
for k in ('control','write_keep','write_close','write_query_close','delayed_writer','delayed_reader'):
 put_summary(summ,k,[v for v in obs if v['mode']==k])
w('disconnection',summ)
interval=[]
for sample,d in [('prior',imm(old)),('repeat',imm(obs))]:
 for k in sorted(set(t['label'][:-1]for t in d)):
  group=[t for t in d if t['label'][:-1]==k]
  for v in '78':
   b=[t for t in group if t['version']==v]
   if b:interval.append(dict(group=sample,name=k,v=v,n=len(b),lo=st(S.mean(agg(b,'lo'))),hi=st(S.mean(agg(b,'hi'))),median=st(S.median(agg(b,'hi'))),late=sum(t['status']=='late'for t in b),close=st(S.mean(agg(b,'close_ms'))),qmax=max(agg(b,'hi'))))
w('by-batch',interval)
cpu=r(P('continuous/cpu.tsv'))
pairs=[]
for ph in ['renew','keep','close']:
 for k in 'CDEFGH':
  g={t['version']:t for t in cpu if t['phase']==ph and t['label'][0]==k}
  if len(g)!=2:
   assert not whole
   continue
  dif={role:st(float(g['8'][role])-float(g['7'][role])) for role in ['total','fast_watch','daemon','heartbeat_watch','supervisor']}
  pairs.append(dict(phase=ph,pair=k,r7=g['7']['total'],r8=g['8']['total'],**dif))
 b=[t for t in pairs if t['phase']==ph]
 if b:print(ph,len(b),'paired delta pp',*[round(S.mean(agg(b,j)),3) for j in ['total','fast_watch','daemon','heartbeat_watch','supervisor']],'min-max',min(agg(b,'total')),max(agg(b,'total')))
w('cpu-pairs',pairs)
