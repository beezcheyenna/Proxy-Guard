if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

import statistics,math,collections,datetime
def percentile(values,q):
 return round(sorted(values)[max(0,math.ceil(len(values)*q)-1)],3)
def utc(t):return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='seconds')
def aggregation(g):
 vals=[x['used']for x in g]
 return dict(since=utc(g[0]['then']),through=utc(g[-1]['time']),samples=len(g),max_guests=max(x['guests']for x in g),min_available_mib=min(x['mem']for x in g),cpu_mean_pct=round(statistics.mean(vals),3),cpu_p90_pct=percentile(vals,.90),cpu_p99_pct=percentile(vals,.99),cpu_peak_pct=round(max(vals),2),cpu_at_least_90pct_samples=sum(z>=90 for z in vals),cpu_psi_peak_pct=round(max(x['psi']for x in g),2),cpu_steal_peak_pct=round(max(x['stolen']for x in g),2),max_observer_gap_s=round(max(x['time']-x['then']for x in g),3),max_task_runqueue_ms=round(max(x['delay'] for x in g),2),swap_in_pages=sum(x['si']for x in g),swap_out_pages=sum(x['so']for x in g))
def summarize(name):
 f=w/'logs'/('host-'+name+'-v14.jsonl')
 points=[];prev=None;checks=0;peaks=collections.defaultdict(list)
 with f.open('rb') as a:
  for line in a:
   if not line.endswith(b'\n'):break
   curr=json.loads(line)
   if prev is not None:
    t0,u0,over0,c0,q0=prev
    t,u,over,c,q=curr
    delta=u-u0
    assert delta>0
    change=[b-a for a,b in zip(c0[0],c[0])]
    total=sum(change[:8])
    if total<=0:prev=curr;continue
    pressure=100*(c[2][0]-c0[2][0])/1e6/delta
    maxdelay=0
    for key in q0.keys()&q.keys():
     if q0[key][0]!=q[key][0]:continue
     before={row[0]:row[2]for row in q0[key][-1]}
     waits=[(row[2]-before[row[0]])/1000 for row in q[key][-1] if row[0]in before]
     if not waits:continue
     delay=max(waits)
     if delay>maxdelay:maxdelay=delay
     peaks[key].append(delay)
    points.append(dict(then=t0,time=t,used=100*(1-sum(change[i]for i in (3,4,7))/total),stolen=100*change[7]/total,psi=pressure,mem=c[1]//1024,guests=len(q),delay=maxdelay,si=c[3][1]-c0[3][1],so=c[3][2]-c0[3][2]))
   prev=curr
 if not points:raise ValueError('missing samples')
 print(name,aggregation(points),'tracked',len(peaks))
 if 'INTERIM' in os.environ:return
 groups=collections.defaultdict(list)
 for x in points:groups[int(x['time']//60)].append(x)
 table('host-'+name+'-minutes',[aggregation(v)for v in groups.values()])
 if peaks:
  table('host-'+name+'-guest-wait',[dict(run=k,samples=len(v),p99_peak_ms=percentile(v,.99),max_runqueue_time_ms=round(max(v),3),samples_above_100ms=sum(t>100 for t in v))for k,v in sorted(peaks.items())])
 save('host-'+name,dict(scope='Ubuntu guest-visible CPU and run queue, not physical host usage',measurements=aggregation(points),guests=len(peaks),source_sha256=sha(w/'bin/observeRun14.py'),evidence_sha256=sha(f)))
import sys
for arg in sys.argv[1:]:
 assert arg in ['trial','reference','full','additional']
 summarize(arg)
