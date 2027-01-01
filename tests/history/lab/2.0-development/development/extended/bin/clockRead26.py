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

import math,datetime,bisect
from statistics import median
def percentile(vals,p):
 return sorted(vals)[min(len(vals)-1,int(len(vals)*p))]
def iso(sec):return datetime.datetime.fromtimestamp(sec,datetime.timezone.utc).isoformat(timespec='milliseconds')
def lines(p):
 for part in p.open('rb'):
  try: yield json.loads(part)
  except (ValueError,TypeError):
   if part.endswith(b'\n'):raise
controls=[]
for x in (o/'timing-control').glob('*/manifest.json'):
 d=x.parent;mf=read(x)
 if not (d/'summary.json').exists():continue
 assert mf['status']==0 and mf['ok'] and mf['powered_off'] and mf['kvm']['enabled'] and mf['id']==d.name
 tag=mf['control'];ver=mf['workload']
 assert tag in ('absent','disabled') and 'OK'in log(d,'codecheck')
 if tag=='absent':
  assert not re.search(r'proxy[-_]guard',log(d,'installed'),re.I)
 else:assert 'enforcement'in log(d,'disabled')
 e=d/'evidence';stats=read(d/'summary.json')
 a=e/'ticks.jsonl';b=e/'counters.jsonl'
 assert sha(a)==stats['ticks'] and sha(b)==stats['counters']
 controls.append((d,mf,tag,list(lines(a)),list(lines(b)),stats))
assert len(controls)>=2 and {k[2]for k in controls}=={'absent','disabled'}
assert len({k[1]['workload']for k in controls})==1
start=min(v[1]['sample_start']for v in controls)-8
end=max(v[1]['sample_end']for v in controls)+8
host=[]
with (w/'logs/host-full-v14.jsonl').open('rb')as f:
 for raw in f:
  try:t=float(raw[1:raw.index(b',')])
  except ValueError:continue
  if t<start:continue
  if t>end:break
  host.append(json.loads(raw))
assert host and end-host[-1][0]<25
metrics=[];events=[];corr=[]
for d,mf,kind,ticks,counts,stats in sorted(controls):
 duration=mf['duration'];guest=mf['id']
 assert len(ticks)==stats['samples'] and duration*.75<=len(counts)<=duration*1.16
 relstart=mf['sample_start'];relend=mf['sample_end']
 assert relend-relstart>=duration-5 and duration-4<ticks[-1][1]-ticks[0][1]<duration+5
 def aligned(t):return relstart+(t-ticks[0][1])
 error_bound=round(max(0,relend-aligned(ticks[-1][1])),3)
 h=[]
 for a,b in zip(host,host[1:]):
  r=a[4].get(guest);s=b[4].get(guest)
  if not r or not s or s[0]!=r[0]:continue
  dt=b[0]-a[0]
  if dt<=0:continue
  stat=[p-q for p,q in zip(b[3][0],a[3][0])]
  total=sum(stat[:8])
  if total<=0:continue
  cpu=100*(1-(stat[3]+stat[4])/total)
  thr={z[0]:z[1:]for z in r[6]}
  waits=[(wt-thr[tid][1])/1000 for tid,runtime,wt in s[6]if tid in thr]
  h.append((a[0],b[0],cpu,(s[1]+s[2]-r[1]-r[2])/dt,max(waits,default=0),s[5]-r[5],dt))
 assert len(h)>=duration*.7
 pairs=[(a[1],b[1],b[1]-a[1],a[2],a[3])for a,b in zip(ticks,ticks[1:])]
 base=median([z[3]for z in pairs]);high=max([z[2]for z in pairs])
 assert abs(high-stats['max_gap'])<.0001
 groups=[]
 for u,t,gap,run,cpu in pairs:
  if gap<.25 and run<.05:continue
  if not groups or u-groups[-1][-1][1]>1.5:groups.append([])
  groups[-1].append((u,t,gap,run,cpu))
 for i,grp in enumerate(groups):
  st,en=grp[0][0],grp[-1][1]
  aa=aligned(st);bb=aligned(en)
  rows=[v for v in h if v[1]>=aa-.3 and v[0]<=bb+error_bound+.3]
  if not rows:raise ValueError('host samples missing')
  detail=dict(run=guest,group=i+1,from_utc_approx=iso(aa),until_utc_approx=iso(bb),time_error_bound_s=error_bound,delayed_samples=len(grp),max_gap_ms=round(max(x[2]for x in grp)*1000,3),max_compute_ms=round(max(x[3]for x in grp)*1000,3),max_process_ms=round(max(x[4]for x in grp)*1000,3),host_cpu_peak=round(max(x[2]for x in rows),1),emulator_cpu_peak=round(max(x[3]for x in rows),1),max_thread_wait_ms=round(max(x[4]for x in rows),2),major_faults=sum(x[5]for x in rows),max_host_interval_s=round(max(x[6]for x in rows),3))
  events.append(detail)
 ref=[x for x in events if x['run']==guest];peaks=[r for r in ref if r['host_cpu_peak']>=75]
 def ms(t):return round(1000*t,3)
 r=dict(control=kind,id=guest,seconds=duration,samples=len(ticks),counter_samples=len(counts),host_cpu_set=' '.join(map(str,mf['host_cpus'])),max_gap_ms=ms(high),p99_gap_ms=ms(percentile([z[2]for z in pairs],.99)),median_compute_ms=ms(base),max_compute_ms=ms(max(z[3]for z in pairs)),max_process_ms=ms(max(z[4]for z in pairs)),gaps_ge_1s=sum(z[2]>=1 for z in pairs),max_realtime_monotonic_delta_ms=ms(max(abs((a[0]-b[0])-(a[1]-b[1]))for a,b in zip(ticks,ticks[1:]))),delayed_groups=len(ref),overlap_host_cpu_75= len(peaks),max_guest_wait_ms=round(max(z[4]for z in h),3),host_time_error_bound_s=error_bound,manifest_sha256=sha(d/'manifest.json'),ticks_sha256=stats['ticks'],counters_sha256=stats['counters'],workload_sha256=mf['workload'])
 print(kind,r['samples'],'max gap ms',r['max_gap_ms'],'median/max compute ms',r['median_compute_ms'],r['max_compute_ms'],'>=1s',r['gaps_ge_1s'],'high host',len(peaks),'/',len(ref),'error s',error_bound)
 metrics.append(r)
table('clock-control',metrics)
if events:table('clock-control-events',events)
save('clock-control-summary',dict(controls=len(metrics),total_samples=sum(v['samples'] for v in metrics),max_gap_ms=max(v['max_gap_ms']for v in metrics),cases=[dict(control=v['control'],run=v['id'])for v in metrics],scope='100 ms samples and a fixed arithmetic workload in otherwise idle KVM guests, on the same host as the concurrent acceptance runs. Timing correlations use approximate host intervals. They do not identify a specific platform cause, rule out all plugin defects or measure user traffic.'))
