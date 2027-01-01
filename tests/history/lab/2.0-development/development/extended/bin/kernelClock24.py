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



import datetime
capture=[];scope=[]
with (dest/'endurance-attempts.csv').open(encoding='utf-8-sig') as fh:
 for row in csv.DictReader(fh):
  if row['stage']!='release'or row['status']!='review'or not row['readings_sha256']:continue
  p=o/'stability'/row['run']/'evidence'
  if not p.exists():p=o/'runs'/row['run']/'evidence'
  pas=p/'steady/passive.jsonl'
  assert sha(pas)==row['readings_sha256']
  data=[json.loads(x)for x in pas.read_bytes().splitlines() if x]
  stamp=datetime.datetime.fromisoformat(row['event_utc']).timestamp()
  a,b=max(((a,b)for a,b in zip(data,data[1:])if stamp-20<b[1]<stamp+10),key=lambda x:x[1][0]-x[0][0])
  assert abs(float(row['max_gap_s'])-(b[0]-a[0]))<.001
  matches=re.findall(r'kernel: \[\s*([0-9.]+)\] clocksource: Long readout interval, skipping watchdog check: cs_nsec: (\d+) wd_nsec: (\d+)',(p/'system.log').read_text(errors='ignore'))
  matches=[float(n)*1e-9 for z,n,v in matches if a[0]-1<=float(z)<=b[0]+1]
  t=dict(firmware=row['firmware'],job=row['job'],run=row['run'],event=row['reason'],begin=datetime.datetime.fromtimestamp(a[1],datetime.timezone.utc).isoformat(),end=datetime.datetime.fromtimestamp(b[1],datetime.timezone.utc).isoformat(),guest_sample_gap_s=round(b[0]-a[0],4),wall_gap_s=round(b[1]-a[1],4),kernel_clock_interval_s=round(max(matches),6)if matches else '',system_log_sha256=sha(p/'system.log'),samples_sha256=sha(pas))
  capture.append(t);scope.append((a[1],b[1],t,[]))
with (w/'logs/host-full-v14.jsonl').open('rb')as trace:
 for raw in trace:
  if not raw.endswith(b'\n'):continue
  at=float(raw[1:raw.index(b',')])
  for a,b,t,group in scope:
   if not a<=at<=b:continue
   j=json.loads(raw)
   if t['run']in j[4]:group.append(j)
for a,b,t,group in scope:
 t.update(host_seconds=None,host_cpu_pct=None,vm_run_cpu_s=None,vm_scheduler_wait_s=None,vm_guest_cpu_s=None,vm_major_faults=None)
 if len(group)>1:
  p,q=group[0],group[-1];sec=q[1]-p[1];top=p[4][t['run']];bot=q[4][t['run']]
  delta=[y-x for x,y in zip(p[3][0],q[3][0])]
  assert sec>0 and top[0]==bot[0]
  start={v[0]:v[1:]for v in top[-1]};fin={v[0]:v[1:]for v in bot[-1]}
  used,wait=[round(sum(fin[i][k]-start[i][k]for i in fin.keys()&start.keys())*1e-6,4)for k in (0,1)]
  t.update(host_seconds=round(sec,4),host_cpu_pct=round(100*(1-(delta[3]+delta[4])/sum(delta[:8])),2),vm_run_cpu_s=used,vm_scheduler_wait_s=wait,vm_guest_cpu_s=(bot[3]-top[3])/os.sysconf('SC_CLK_TCK'),vm_major_faults=bot[5]-top[5])
print([(v['firmware'],v['guest_sample_gap_s'],v['kernel_clock_interval_s'],v['host_cpu_pct'],v['vm_run_cpu_s'],v['vm_scheduler_wait_s'])for v in capture])
table('endurance-guest-clock',capture)
save('endurance-guest-clock-scope',dict(failed_after_observations=len(capture),kernel_reports=sum(bool(x['kernel_clock_interval_s'])for x in capture),scope='Largest independent guest sample gap ending near the failed observation. Host averages cover only complete samples inside the gap. Run and wait times are sums across QEMU threads present at both boundaries and may exceed elapsed time. Host CPU is the Linux virtual host. No physical hypervisor trace was taken.'))
