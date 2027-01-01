if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,math,statistics as st
from pathlib import Path as P
f=next(P("vm/runs").glob("*split6-1-*/ow24/evidence/log.txt"))
a=[{k:int(v)for k,v in x.items()}for x in csv.DictReader(f.open(),delimiter=" ")]
assert len(a)==384
b=[]
for i,z in enumerate(a,2):
 if z['kind']not in (2,3,5,6):continue
 n=z['send_end']-z['send_start'];finish=n+z['ack_and_close']
 late=z['kind'] in (2,5)
 if late:assert z['free_start']>=z['send_start']+finish
 b.append(dict(raw_line=i,scenario='service'if z['kind'] in (2,3)else'health',release='after'if late else'normal',nice=z['nice'],round=z['cycle'],start_ns=z['send_start'],end_ns=z['send_end'],elapsed_ns=n,send_ms=n/1e6,below_100us=n<100000,send_to_return_ms=finish/1e6,query_ms=round((z['fetch_end']-z['fetch_start'])/1e6,6),release_ms=round((z['free_end']-z['free_start'])/1e6,6),overlap=bool(z['free_start']<z['send_end']and z['free_end']>z['send_start'])))
def wr(n,data):
 with open('report/'+n+'.tsv','w')as h:
  w=csv.DictWriter(h,fieldnames=list(data[0].keys()),delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(data)
def q(z):return sorted(z)[math.ceil(.95*len(z))-1]
wr('send-96',[x for x in b if x['release']=='after'])
wr('compare-192',b)
out=[]
for scenario in ['service','health','both']:
 for release in ['normal','after']:
  rows=[r for r in b if r['release']==release and (r['scenario']==scenario or scenario=='both')]
  v=[r['send_ms'] for r in rows];e=[r['send_to_return_ms']for r in rows]
  out.append(dict(scenario=scenario,release=release,n=len(v),median=round(st.median(v),7),p95=q(v),maximum=max(v),below=sum(r['below_100us'] for r in rows),over40=sum(x>40 for x in v),return_p95=q(e),return_max=max(e),overlap=sum(x['overlap']for x in rows)))
print(out[-2:])
wr('send-summary',out)
assert out[-1]['below']==96 and out[-1]['maximum']==0.07497 and out[-2]['over40']==80

