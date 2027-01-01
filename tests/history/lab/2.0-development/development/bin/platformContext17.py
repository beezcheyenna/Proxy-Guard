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
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

import statistics,collections,datetime
start=1797434750
end=1797435840
to_utc=lambda x:datetime.datetime.fromtimestamp(x,datetime.timezone.utc).strftime('%H:%M:%S')
gaps={}
for batch in ['v12','v13']:
 root=w/'artifacts'/batch
 for f in sorted(root.glob('runs/*/manifest.json')):
  v=read(f)
  if not(v.get('stopped') and start<v.get('end',0) and v.get('created',0)<end):continue
  e=f.parent/'evidence'
  for pattern in ['**/pg-native-status-history.jsonl','**/schedule-states.jsonl']:
   for trace in sorted(e.glob(pattern)):
    history=[]
    for line in trace.read_bytes().splitlines():
     t=json.loads(line)
     uptime=t.get('observed_monotonic',t.get('uptime'))
     state=t['status']
     wall=t.get('wall') or state.get('sampled_at')
     if isinstance(uptime,(float,int)) and isinstance(wall,(float,int)):history.append((uptime,wall,state.get('enforcement')))
    for i in range(3,len(history)-2):
     prev,a=history[i-1],history[i]
     gap=a[0]-prev[0]
     if not(start<a[1]<end) or gap<3 or abs(gap-(a[1]-prev[1]))>1.5:continue
     sides=[history[j][0]-history[j-1][0] for j in (i-2,i-1,i+1,i+2)]
     if not all(0<q<1.6 for q in sides):continue
     key=(v['id'],round(a[0],2))
     if key in gaps:continue
     gaps[key]=dict(batch=batch,run=v['id'],fw=v['fw'],test=v.get('test'),client=v.get('combo'),time_utc=to_utc(a[1]),interval_s=round(gap,3),nearby_median_s=round(statistics.median(sides),3),before=prev[2],after=a[2],sha256=sha(trace))
print('isolated status poll gaps',len(gaps),'runs',len(set(k[0] for k in gaps)))

raw=w/'logs/loadtest17.jsonl'
watch=sorted(gaps.values(),key=lambda r:(r['time_utc'],r['run']))
signals=[json.loads(x)for x in raw.read_bytes().splitlines(keepends=True)if x.endswith(b'\n')]
assert signals[0]['utc']>1797435105 and signals[0]['utc']<1797435106
host=[]
for a,b in zip(signals,signals[1:]):
 assert 0<b['age']-a['age']<5
 c=[j-i for i,j in zip(a['cpu'],b['cpu'])]
 busy=100*(1-(c[3]+c[4]+c[7])/sum(c))
 stamp=int(b['utc'])
 host.append(dict(utc=to_utc(stamp),guests=b['guests'],busy_pct=round(busy,2),available_MiB=b['mem'][0]//1024,max_clock_gap_ms=round(b['max_gap']*1000,1),wait_pct=round(100*c[4]/sum(c),2),steal_pct=round(100*c[7]/sum(c),2)))
window=[t for t in host if '15:31:46'<=t['utc']<'15:46:00']
assert 825<len(window)<865
def event(t):
 x=[v for v in host if abs((datetime.datetime.strptime(v['utc'],'%H:%M:%S')-datetime.datetime.strptime(t,'%H:%M:%S')).total_seconds())<=3]
 assert x
 return max(q['busy_pct']for q in x)
aligned=[]
for marker,case in [('15:31:46','endurance/003'),('15:31:46','finalMatrix/000'),('15:40:17','matrixStatus/000'),('15:42:23','compat/014'),('15:47:31','matrixReplay/000')]:
 peak=event(marker)
 assert peak>80
 aligned.append(dict(job=case,utc=marker,window_s=7,peak_busy_pct=peak))
filter_range=lambda first,last:[s for s in watch if first<=s['time_utc']<=last and s['interval_s']>=4.5]
simultaneous=filter_range('15:29:25','15:29:29')
assert len({v['run']for v in simultaneous})>=7 and len({v['fw']for v in simultaneous})>=4
print('server',len(window),round(statistics.mean(t['busy_pct']for t in window),2),max(t['busy_pct']for t in window),'cluster',len(set(t['run']for t in simultaneous)))
print('peak in seven seconds',[q['peak_busy_pct']for q in aligned])
if os.environ.get('INTERIM'):quit()
control=read(dest/'matched-guest-results.json');ca=csvs('matched-guest-sampling')
assert len(ca)==4 and control['common_interval_s']>=360
assert signals[-1]['age']>=7100
assert len({t['run']for t in ca})==4
table('host-load-samples',host)
table('guest-sampling-intervals',watch)
table('failure-window-load',aligned)
save('load-observations',dict(sample_period='15:31:46 to 15:46:00 UTC',host_samples=len(window),peak_busy_pct=max(t['busy_pct']for t in window),mean_busy_pct=round(statistics.mean(t['busy_pct']for t in window),2),maximum_guests=max(t['guests']for t in window),intervals_ending_within_5s=len({v['run']for v in simultaneous}),firmware_count=len({v['fw']for v in simultaneous}),shared_timing_gaps_in_followup=control['shared_pauses'],sampling_method='Status poll intervals can include deliberate work. They are not a direct measurement of guest descheduling. Earlier two incidents preceded host CPU logging.',causality_proven=False,host_log_sha256=sha(raw)))
