if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,statistics as st, math
from pathlib import Path as P
def q(v):return sorted(v)[math.ceil(len(v)*.95)-1]
data=[]
for p in sorted(P('vm/runs').glob('*none-query*/ow24/evidence/log.txt')):
 if not p.exists() or not (p.parents[2]/'case.json').exists():continue
 a=list(csv.DictReader(p.open(),delimiter=' '))
 if not a:continue
 for r in a:
  r={k:int(v)for k,v in r.items()}
  def ms(n):return round(n/1e6,6)
  w=r['send_end']-r['send_start']
  data.append(dict(case=p.parents[2].name[-8:],**r,ms=ms(w),res=ms(w-r['cpu']-r['schedwait']),read_ms=ms(r['query_end']-r['query_start']),overlap=int(r['query_start']<r['send_start']<r['query_end']),remaining=ms(r['query_end']-r['send_start'])if r['query_end']else 0,other=ms(r['other_send_end']-r['other_send_start'])))
def wr(p,data):
 with open('report/'+p+'.tsv','w')as f:
  c=csv.DictWriter(f,fieldnames=list(data[0].keys()),delimiter='\t',lineterminator='\n')
  c.writeheader();c.writerows(data)
wr('query',data)
summ=[]
for jobs in [0,6]:
 for k in range(8):
  for level in ['all',0,-5,-10]:
   d=[x for x in data if x['jobs']==jobs and x['kind']==k and(level=='all' or x['nice']==level)]
   if not d:continue
   z=[x['ms']for x in d]
   r=[x['res']for x in d]
   overlap=[x for x in d if x['overlap']]
   long=[x for x in d if x['res']>=5 and x['vol']>0]
   stt=dict(jobs=jobs,kind=k,nice=level,n=len(d),median=round(st.median(z),6),p95=q(z),peak=max(z),over40=sum(x>40 for x in z),sleep5=len(long),sleep40=sum(x['res']>40 for x in long),overlap=len(overlap),both=sum(x['overlap']for x in long),resmax=max(r),maxquery=max(x['read_ms']for x in d))
   summ.append(stt)
   if level=='all':print(*[round(a,2) if isinstance(a,float)else a for a in stt.values()])
wr('query-summary',summ)
print('max')
for x in sorted(data,key=lambda b:-b['res'])[:6]:
 print(*[x[k]for k in ['jobs','kind','nice','ms','res','overlap','read_ms','remaining','vol','invol']])
