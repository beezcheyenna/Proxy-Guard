if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
from datetime import datetime,timezone
from statistics import mean,median
import math,itertools
utc=lambda s:datetime.fromtimestamp(s,timezone.utc).strftime('%H:%M:%S')
interim=os.getenv('INTERIM')
def jsonls(p):return [json.loads(x)for x in p.read_bytes().splitlines(keepends=True)if x.endswith(b'\n')]
def deltas(a,b):return [y-x for x,y in zip(a,b)]
def measure(a,b):
 c=deltas(a['cpu'],b['cpu'])
 return round(100*(1-(c[3]+c[4]+c[7])/sum(c[:8])),2)
raw=w/'logs/loadtest17.jsonl';vmf=w/'logs/hostVmStats17.jsonl'
all_samples=jsonls(raw)
windows=[]
for t,t2,name in [('15:31:46','15:46:00','high parallelism'),('15:50:27','15:57:54','timing comparison'),('16:00:36','16:25:34','18-slot limit')]:
 part=[(a,b)for a,b in zip(all_samples,all_samples[1:])if t<=utc(b['utc'])<t2]
 if not part:continue
 values=[measure(a,b)for a,b in part]
 perc=lambda k:sorted(values)[math.ceil(len(values)*k)-1]
 seconds90=[sum(b['utc']-a['utc']for a,b in block)for yes,block in itertools.groupby(part,lambda pair:measure(*pair)>=90)if yes]
 a=part[0][0];b=part[-1][1];swaps=deltas(a['swap'],b['swap'])
 windows.append(dict(window=name,start_utc=utc(a['utc']),end_utc=utc(b['utc']),samples=len(part),min_guests=min(r['guests']for _,r in part),max_guests=max(r['guests']for _,r in part),weighted_cpu_pct=measure(a,b),p95_cpu_pct=perc(.95),p99_cpu_pct=perc(.99),peak_cpu_pct=max(values),seconds_above_or_at_90pct=round(sum(seconds90),1),longest_above_or_at_90pct_s=round(max(seconds90,default=0),1),min_available_mib=min(r['mem'][0]for _,r in part)//1024,swap_in_pages=swaps[0],swap_out_pages=swaps[1]))
print('load:',[(x['samples'],x['max_guests'],x['weighted_cpu_pct'],x['p99_cpu_pct'],x['peak_cpu_pct'],x['seconds_above_or_at_90pct'])for x in windows])
q=jsonls(vmf)
hz=os.sysconf('SC_CLK_TCK')
dist=[]
for a,b in zip(q,q[1:]):
 elapsed=b['utc']-a['utc']
 assert 0<elapsed<4
 seen=set(a['q'])&set(b['q'])
 if not seen:continue
 times=[deltas(a['q'][k],b['q'][k])for k in seen]
 assert all(v[2]>=0 for v in times)
 active=sum(z[2]>=.7*hz*elapsed for z in times)
 d={k:v-a['vm'][k]for k,v in b['vm'].items()}
 dist.append(dict(end_utc=utc(b['utc']),n=len(seen),active=active,shared=active>=.75*len(seen),logical_cpu=round(sum(v[2]for v in times)/(hz*elapsed),2),busy_pct=measure(a,b),minor_faults=sum(v[3]for v in times),major_faults=sum(v[4]for v in times),**d))
groups=[]
for shared in (True,False):
 g=[v for v in dist if v['shared']==shared]
 if not g:continue
 groups.append(dict(shared=shared,samples=len(g),min_guests=min(v['n']for v in g),max_guests=max(v['n']for v in g),median_guests_cpu=median(v['logical_cpu']for v in g),median_busy_pct=median(v['busy_pct']for v in g),p99_busy_pct=sorted(v['busy_pct']for v in g)[math.ceil(len(g)*.99)-1],**{k:sum(v[k]for v in g)for k in ['major_faults','numa_pte_updates','numa_pages_migrated','pswpin','pswpout']}))
print('host vm samples:',[(t['shared'],t['samples'],t['median_guests_cpu'],t['median_busy_pct'],t['pswpin'],t['pswpout'])for t in groups])
if interim:quit()
assert len(windows)==3 and len(part)>1450 and len(q)==3000 and len(dist)==2999
table('host-window-usage',windows)
table('host-per-process-usage',groups)
table('host-virtual-memory-observations',dist)
save('host-interval-summary',dict(window_intervals=windows,scope='UTC, 16 Dec 2026. CPU utilization is measured on the Ubuntu VM running the isolated KVM guests. Test mix and timing vary across windows. Intervals are descriptive only.',per_process=groups,per_process_span_s=round(q[-1]['utc']-q[0]['utc'],3),per_process_conditions='Same guest time threshold as incident samples, measured at half-second intervals using guests present at both endpoints.',source_sha256=sha(vmf)))
