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


from datetime import datetime as DT,timezone as TZ
by_end=collections.defaultdict(list)
times=collections.Counter();records=[];skipped=[]
seen=set();small=0
for f in sorted((o/'campaigns').glob('*/progress.json')):
 for r in read(f):
  if r['state'] not in ('passed','review')or not r.get('ref'):continue
  job=f.parent.name+'/'+str(r['index']).zfill(3)
  d=o/'runs'/r['ref'];e=d/'evidence'
  if not e.is_dir():continue
  paths=sorted(e.glob('client-pair/*/pg-native-status-history.jsonl'))or([e/'pg-native-status-history.jsonl'] if (e/'pg-native-status-history.jsonl').is_file()else [])
  for hist in paths:
   mode=hist.parent.name if hist.parent!=e else 'single'
   key=r['ref']+'/'+mode;assert key not in seen;seen.add(key)
   a=[json.loads(l)for l in hist.read_bytes().splitlines()if l]
   if len(a)<2:skipped.append((job,mode));continue
   for first,second in zip(a,a[1:]):
    sec=second['observed_monotonic']-first['observed_monotonic']
    if sec<4:small+=1;continue
    x=first['status'];y=second['status'];t=y.get('sampled_at')
    if not t or t<r['start']-60 or t>r['end']+60:skipped.append((job,mode));continue
    item=dict(job=job,mode=mode,fw=r['args'][0],client=r['args'][2]if len(r['args'])>2 else '',run=r['ref'],duration_s=round(sec,3),observed_after_utc=DT.fromtimestamp(t,TZ.utc).isoformat(),previous=x.get('enforcement'),after=y.get('enforcement'),previous_phase=x.get('phase'),after_phase=y.get('phase'),probe_waiting=y.get('probe_waiting'),earlier_stable_s=(x.get('fast_watch')or{}).get('stable_elapsed'),later_stable_s=(y.get('fast_watch')or{}).get('stable_elapsed'),evidence_sha256=sha(hist))
    by_end[t].append(item)
    records.append(item)
print('histories',len(seen),'gaps',len(records),'omitted',len(skipped))
host={}
p=w/'logs/host-full-v14.jsonl'
older=None
for ln in p.open('rb'):
 if not ln.endswith(b']\n'):continue
 newer=json.loads(ln)
 if older and .75<=newer[1]-older[1]<=1.25 and newer[2]<=250 and older[2]<=250:
  span=newer[1]-older[1]
  ticks=[j-i for i,j in zip(older[3][0],newer[3][0])]
  n=max(1,sum(ticks[:8]))
  cpu=(n-sum(ticks[3:5])-ticks[7])*100/n
  psi=[(j-i)/span/1e4 for i,j in zip(older[3][2],newer[3][2])]
  guest=ticks[8]*100/n
  host[int(newer[0])]=[cpu,guest,*psi]
 older=newer
counts=collections.Counter()
for t,items in by_end.items():
 around=set(x['run']for ti in range(t-2,t+3)for x in by_end.get(ti,[]))
 for item in items:
  samples=[host[q]for q in range(t-int(item['duration_s'])-1,t+2)if q in host]
  highs=[round(max(row[k] for row in samples),2)for k in range(5)]if samples else [None]*5
  item.update(distinct_guests_with_gap_nearby=len(around),sample_count=len(samples),peak_cpu_pct=highs[0],peak_guest_pct=highs[1],peak_cpu_pressure_pct=highs[2],peak_memory_pressure_pct=highs[3],peak_io_pressure_pct=highs[4])
  counts['concurrent' if len(around)>1 else 'isolated']+=1
  if item['duration_s']>=5:counts['five']+=1
  if len(around)>1 and item['duration_s']>=5:counts['concurrent_five']+=1
  if samples and highs[0]>=90:counts['high_cpu']+=1
  if samples and highs[2]>=40:counts['high_pressure']+=1
  if item['previous']=='allowing'and item['after']=='blocked':counts['to_block']+=1
if records:table('status-observation-gaps',sorted(records,key=lambda x:x['observed_after_utc']))
save('status-observation-timing',dict(histories=len(seen),omitted=len(skipped),below_4s=small,at_least_4s=len(records),at_least_5s=counts['five'],other_vm_gap_nearby=counts['concurrent'],over_5s_other_vm_gap_nearby=counts['concurrent_five'],peak_cpu_90=counts['high_cpu'],peak_cpu_pressure_40=counts['high_pressure'],allow_followed_by_block=counts['to_block'],scope='Consecutive recorded client status observations within each test. A gap can include test work. Clocks in separate guests and the host can drift. Concurrent counts require a second guest with a >=4s observation gap ending within two seconds. CPU and pressure maxima are adjacent samples. These observations do not establish a root cause.'))
print(dict(counts))
