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

import time,datetime,bisect
def iso(x):return datetime.datetime.fromtimestamp(x,datetime.timezone.utc).isoformat(timespec='seconds')if x else ''
def parse(f):return [json.loads(x)for x in f.read_bytes().splitlines() if x]
def statusgap(z,i):
 a,b=z[i-1],z[i]
 return b['observed_monotonic']-a['observed_monotonic']
def collect(h,m,title,guest):
 z=parse(h)
 if len(z)<2:return
 msg=''
 if guest.exists():
  lines=guest.read_text(errors='replace').splitlines()
  for s in lines[::-1]:
   if s.startswith('AssertionError: '):
    msg=s[16:].split(':',1)[0][:150]
    break
   if s.startswith('subprocess.CalledProcessError: '):
    msg=s[31:][:150]
    break
 events=[]
 for i in range(1,len(z)):
  x=z[i-1]['status'];y=z[i]['status'];a=x.get('fast_watch')or{};b=y.get('fast_watch')or{}
  if not ('sampled_at'in x and 'sampled_at'in y):continue
  if not isinstance(a,dict)or not isinstance(b,dict):continue
  gap=statusgap(z,i)
  stable=(a.get('episode')or{}).get('stable_elapsed')or a.get('stable_elapsed')or 0
  new=(b.get('episode')or{}).get('stable_elapsed')or b.get('stable_elapsed')or 0
  if gap<1 and not(x.get('enforcement')=='allowing'and y.get('enforcement')=='blocked'):continue
  if a.get('phase')=='sensitive'and x.get('enforcement')=='allowing'and gap>=1:events.append((i,stable))
  if gap<1.8:continue
  beat=x['sampled_at'];end=y['sampled_at']
  if not isinstance(beat,(int,float))or not isinstance(end,(int,float)):continue
  r=dict(tag=title,fw=m['fw'],run=m['id'],test=m['test'],combo=m.get('combo',''),guest_mode=h.parent.name if title.startswith('pair')else m.get('mode',''),guest_failure=msg,sampled_from_utc=iso(beat),sampled_until_utc=iso(end),seconds=round(gap,3),sampled_from=beat,sampled_until=end,from_mono=round(z[i-1]['observed_monotonic'],3),until_mono=round(z[i]['observed_monotonic'],3),earlier_phase=a.get('phase',''),later_phase=b.get('phase',''),stable_s=stable,next_stable_s=new,before=x.get('enforcement',''),after=y.get('enforcement',''),earlier_lease_s=a.get('permit_remaining'),later_lease_s=b.get('permit_remaining'),previous_status=x.get('last_probe_ok'),subsequent_status=y.get('last_probe_ok'),host_samples=0,max_host_util_pct='',max_host_psi_pct='',qemu_pct_peak='',qemu_thread_wait_ms_peak='',max_other_vms_same_second=0,history_sha256=sha(h))
  if beat<=end and m['start']-35<beat<m['end']+35 and end-beat<60:
   for n in range(beat-1,end+2):wants[n].append(r)
  records.append(r)
 failures.append(dict(tag=title,guest=m['id'],fw=m['fw'],label=msg,job=m['test'],checks_seen=len(z),max_sample_gap_s=round(max(statusgap(z,i)for i in range(1,len(z))),3),max_sensitive_gap_s=round(max((statusgap(z,i) for i,q in events),default=0),3),history_sha256=sha(h)))
records=[];wants=collections.defaultdict(list);failures=[]
for a in ['runs','x86-reduced']:
 for f in (o/a).glob('*/manifest.json'):
  m=read(f)
  if not m.get('stopped')or m.get('ok')or 'end'not in m:continue
  e=f.parent/'evidence'
  if not e.is_dir():continue
  for h in e.glob('client-pair/*/pg-native-status-history.jsonl'):
   collect(h,m,'pair-'+a,h.parent/'guest.log')
  h=e/'pg-native-status-history.jsonl'
  if h.is_file():collect(h,m,a,e/'test.log')
def larger(r,k,n):r[k]=round(max(r.get(k)or 0,n),1)
if wants:
 prior=None
 with (w/'logs/host-full-v14.jsonl').open('rb')as f:
  for line in f:
   try:ts=float(line[1:line.index(b',')])
   except ValueError:continue
   if int(ts)not in wants:prior=line;continue
   if not prior:prior=line;continue
   try:a=json.loads(prior);b=json.loads(line)
   except ValueError:prior=line;continue
   prior=line;dt=b[0]-a[0];counts=[v-u for u,v in zip(a[3][0],b[3][0])]
   if dt<=0 or sum(counts[:8])<=0:continue
   util=100*(1-sum(counts[3:5])/sum(counts[:8]));pressure=(b[3][2][0]-a[3][2][0])/dt/1e4
   for r in wants[int(ts)]:
    r['host_samples']+=1
    larger(r,'max_host_util_pct',util);larger(r,'max_host_psi_pct',pressure)
    k=r['run'];p=a[4].get(k);q=b[4].get(k)
    if p and q and p[0]==q[0]:
     larger(r,'qemu_pct_peak',(q[1]+q[2]-p[1]-p[2])/dt)
     prev={z[0]:z[2]for z in p[6]}
     waits=[(wait-prev[t])/1e3 for t,cpu,wait in q[6]if t in prev]
     if waits:larger(r,'qemu_thread_wait_ms_peak',max(waits))
 windows=collections.defaultdict(set)
 for r in records:
  if r['seconds']>=3 and r['sampled_from']<=r['sampled_until']<=r['sampled_from']+60:
   for k in range(r['sampled_from'],r['sampled_until']+1):windows[k].add(r['run'])
 for r in records:
  if r['sampled_from']<=r['sampled_until']<=r['sampled_from']+60:
   r['max_other_vms_same_second']=max(len(windows[k]-{r['run']})for k in range(r['sampled_from'],r['sampled_until']+1))
 if records:table('interrupted-client-intervals',records)
 if failures:table('interrupted-client-history',failures)
s=[v for v in records if v['seconds']>=3 and v['before']=='allowing'and v['earlier_phase']=='sensitive']
peers=[v for v in s if v['max_other_vms_same_second']]
print('histories',len(failures),'samples >=1.8s',len(records),'sensitive gaps >=3s',len(s),'overlap another VM',len(peers))
for r in sorted(peers,key=lambda v:-v['seconds'])[:6]:print(r['run'][-6:],r['sampled_from_utc'][11:19],r['seconds'],r['max_host_util_pct'],r['qemu_thread_wait_ms_peak'],r['after'])
save('interrupted-client-summary',dict(reference='Closed unsuccessful VMs with exported PG status history for both passed and failed modes. Sampling is intentionally discontinuous during some steps. These are test observations only. Guest timestamps are reported to one second. Correlation does not establish why any test failed.',inspected_histories=len(failures),sensitive_3s=len(s),coincident_3s_in_other_vm=len(peers),host_peak_75pct=sum((r['max_host_util_pct']or 0)>=75 for r in s),guard_reported_blocked_after_gap=sum(r['after']=='blocked' for r in s),worst_gap=max([r['seconds']for r in s]or[0])))
