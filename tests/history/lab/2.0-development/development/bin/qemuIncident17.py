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
import statistics, datetime as dt
qf=w/'logs/qemuperf17.jsonl'
logs=[json.loads(v) for v in qf.read_bytes().splitlines()]
hz=os.sysconf('SC_CLK_TCK')
def utc(sec):return dt.datetime.fromtimestamp(sec,dt.timezone.utc).isoformat(timespec='milliseconds')
def sample(a,b):
 duration=b['utc']-a['utc'];assert .8<duration<2.5
 ticks=duration*hz;guests=b['guests']
 assert len(guests)>=15
 busy=sum(r[2]>=.7*ticks for r in guests.values())
 pct=100*(1-(b['wait']+b['idle'])/b['total'])
 return dict(end=utc(b['utc']),duration_ms=round(duration*1000,1),active=busy,count=len(guests),at_least_75pct=busy>=.75*len(guests),busy_pct=round(pct,2),guest_cpu=round(b['guest']/ticks,3))
series=[sample(a,b) for a,b in zip(logs,logs[1:])]
hit=sum(v['at_least_75pct']for v in series)
print(len(series),hit)
assert len(series)==899 and hit==24
observations=[]
for group,n,tz,prompt in [('matrixStatus',0,0,'无法校验出口 IPv4'),('compat',14,8,'curl=56, HTTP=0, 4539ms'),('matrixReplay',0,0,'UDP: timeout, udp_reply, 2001ms')]:
 progress=read(o/'campaigns'/group/'progress.json')
 if group=='compat' and not (o/'admission-batch/merged').exists():progress=read(o/'admission-batch/queue.json')
 task=next(v for v in progress if v['index']==n)
 assert task['state']=='review'
 run=task['ref'];folder=o/'runs'/run
 m=read(folder/'manifest.json');assert not m['ok'] and m['stopped']and m['powered_off']
 log=folder/'evidence/system.log'
 stamps={dt.datetime.strptime(t[:24],'%a %b %d %H:%M:%S %Y').replace(tzinfo=dt.timezone(dt.timedelta(hours=tz))).timestamp()for t in log.read_text(errors='replace').splitlines() if prompt in t and 'proxy-guard:' in t}
 assert len(stamps)==1
 stamp=stamps.pop()
 assert m['created']<=stamp<=m['end']
 i=next(j for j,r in enumerate(logs[1:]) if r['utc']>=stamp)
 row=series[i];before=logs[i];after=logs[i+1]
 assert before['utc']<=stamp<=after['utc']<stamp+1
 assert row['at_least_75pct'] and run in after['guests']
 amount=after['guests'][run][2]/(hz*(after['utc']-before['utc']))
 assert amount>.7
 seconds=[s for s,a,b in zip(series,logs,logs[1:])if b['utc']>=stamp and a['utc']<stamp+1]
 assert all(v['at_least_75pct']for v in seconds)
 observations.append(dict(job=group+'/%03d'%n,run=run,log_utc=utc(stamp),local_offset_h=tz,**row,affected_guest_cpu=round(amount,3),log_sha256=sha(log)))
print([(q['job'],q['log_utc'][11:19],q['active'],q['count'])for q in observations])
table('incident-guest-cpu',observations)
table('guest-cpu-window',series)
save('incident-guest-samples',dict(histogram_samples=len(series),intervals_high=hit,median_active=statistics.median(v['active']for v in series),log_matches=len(observations),first=utc(logs[0]['utc']),last=utc(logs[-1]['utc']),process_evidence_sha256=sha(qf),threshold='Guest time of at least 70% of one logical CPU in at least 75% of measured lab VMs. Not a limit on multi-vCPU machines.',time_alignment='Host sample containing the second boundary of the guest log. The same classification holds for every host sample overlapping that second.',caution='Descriptive, retrospective threshold. Consecutive samples are dependent. A common workload or a shared slowdown could raise guest time. Earlier events without per-process samples excluded.',cause_confirmed=False))
