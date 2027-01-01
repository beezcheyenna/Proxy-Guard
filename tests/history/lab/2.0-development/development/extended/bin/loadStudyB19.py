if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')


import datetime,time
ts=lambda t:datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='seconds')
m=[json.loads(l) for l in (w/'logs/common-policy19.jsonl').read_bytes().splitlines()]
t0=m[0]['time']
assert m[0]['before']==24 and m[0]['after']==15
limit=720
period=[('earlier baseline',t0-765,t0-45,24),('reduced',t0+105,t0+825,15)]
for i,step in enumerate(m[1:]):
    stop=m[i+2]['time']if i+2<len(m) else min(time.time()-10,step['time']+825)
    period.append(('restoration'+str(i+1),step['time']+105,stop,step['after']))
f=w/'logs/host-full-v14.jsonl'
series=[];a=None
with f.open('rb')as z:
 for l in z:
    if not l.endswith(b']\n'):continue
    t=float(l[1:l.index(b',')])
    if t<t0-769:continue
    if t>period[-1][2]+3:break
    b=json.loads(l)
    if a is not None and b[1]>a[1]:
        delta=[n-j for n,j in zip(b[3][0],a[3][0])]
        s=sum(delta[:8]);sec=b[1]-a[1]
        if s>0:
            cpu=100*(1-(delta[3]+delta[4]+delta[7])/s)
            pressure,mp,io=[(n-j)/10000/sec for n,j in zip(b[3][2],a[3][2])]
            series.append(dict(t=t,seconds=sec,read_ms=max(a[2],b[2]),cpu=cpu,pressure=pressure,mem_pressure=mp,io=io,mem_gib=b[3][1]/2**20,guest_cpu=100*delta[8]/s))
    a=b
stats=[]
for label,start,end,cap in period:
    q=[r for r in series if start<=r['t']<end]
    if not q:continue
    def mean(k):return round(sum(x[k]*x['seconds'] for x in q)/sum(x['seconds']for x in q),3)
    def perc(k,p):return round(sorted(x[k]for x in q)[round((len(q)-1)*p)],3)
    def tot(k,t):return round(sum(x['seconds']for x in q if x[k]>=t),3)
    reliable=[x for x in q if x['read_ms']<=250 and .75<=x['seconds']<=1.25]
    def valid(k,p):return round(sorted(x[k]for x in reliable)[round((len(reliable)-1)*p)],3)
    z=dict(slow_samples=len(q)-len(reliable),interval=label,start_utc=ts(start),end_utc=ts(q[-1]['t']),common_cap=cap,seconds=round(sum(x['seconds']for x in q),2),samples=len(q),cpu_average=mean('cpu'),cpu_p95=perc('cpu',.95),cpu_max=perc('cpu',1),time_at_90_s=tot('cpu',90),qemu_cpu_average=mean('guest_cpu'),cpu_pressure_average=mean('pressure'),cpu_pressure_p95=valid('pressure',.95),cpu_pressure_max=valid('pressure',1),time_at_30_cpu_pressure_s=round(sum(x['seconds']for x in reliable if x['pressure']>=30),2),mem_available_min_gib=perc('mem_gib',0),mem_pressure_max=valid('mem_pressure',1),io_pressure_max=valid('io',1))
    print(label,*(z[k]for k in 'seconds cpu_average cpu_p95 cpu_max time_at_90_s cpu_pressure_average cpu_pressure_max time_at_30_cpu_pressure_s mem_available_min_gib'.split()))
    stats.append(z)
if not os.getenv('INTERIM'):
 assert len(stats)==len(m)+1 and all(float(x['seconds'])>300 for x in stats)
 table('host-load-control',stats)
 save('host-load-method',dict(cpu='Linux aggregate CPU percentage excluding idle, iowait and steal. Guest time is a subset.',pressure='Elapsed fraction with tasks waiting for CPU, RAM or I/O from Linux pressure stall counters. The beginning of a read is logged. Pressure percentiles, peaks and threshold times use only intervals from 0.75 to 1.25 seconds with both reads at most 250 milliseconds. Pressure averages include all intervals. Slow intervals are counted.',scope='The common cap omits separate ARM, UI, timing and occupied long-running slots. A shorter queue limit cannot interrupt existing tests. Guest mix changes with time. This experiment provides context for latency without assigning cause.'))
