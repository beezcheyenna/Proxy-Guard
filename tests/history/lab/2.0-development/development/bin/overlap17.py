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
import datetime as dt, statistics
def utc(t):return dt.datetime.fromisoformat(t).timestamp()
def base(v):return (w/'opt/proto'/(v+'pulse11.c')).read_text().split('static volatile uint64_t saved=19;',1)[1].split('int main(void)',1)[0].strip()
assert base('host')==base('')
control=read(dest/'matched-guest-results.json')
labels=['ow24-bare','ow25-bare','ow25-guard-p2s','host']
by={v['sample']:v for v in csvs('matched-guest-sampling')}
assert set(by)==set(labels)
left=utc(control['common_start']);right=utc(control['common_end'])
data={}
for label,r in by.items():
 f=o/'pulse'/('host.csv'if label=='host' else r['run']+'/evidence/cadence.csv')
 assert sha(f)==r['times_sha256']
 series=[{k:int(v)for k,v in z.items()}for z in csv.DictReader(f.open())]
 data[label]=[z for z in series if left<=z['wall_us']/1e6<=right]
def windows(k):
 return [(a['wall_us']/1e6,b['wall_us']/1e6,(b['up_us']-a['up_us'])/1000,a,b)for a,b in zip(data[k],data[k][1:])]
qemuf=w/'logs/pulsemeter17.jsonl'
ql=[json.loads(x)for x in qemuf.read_bytes().splitlines(keepends=True)if x.endswith(b'\n')]
hz=os.sysconf('SC_CLK_TCK')
assert ql[0]['utc']<left+80 and ql[-1]['utc']>right
def activity(lo,hi):
 rows=[]
 for a,b in zip(ql,ql[1:]):
  if b['utc']<lo or a['utc']>hi:continue
  span=b['utc']-a['utc']
  assert .8<span<2.5
  n=sum(v[2]/(hz*span)>=.70 for v in b['guests'].values())
  rows.append((n,len(b['guests']),round(100*(1-(b['wait']+b['idle'])/b['total']),2)))
 return max(rows)
concurrent=[];probe=[]
for l,h,g,before,after in windows(labels[2]):
 if g<3000:continue
 matches={}
 for k in labels:
  matches[k]=max((v for v in windows(k) if v[0]<h and l<v[1]),key=lambda v:v[2])
 low=max(matches[k][0]for k in labels[:3]);high=min(matches[k][1]for k in labels[:3])
 utc_start=dt.datetime.fromtimestamp(l,dt.timezone.utc).isoformat(timespec='milliseconds')
 assert high>low and all(matches[k][2]>1500 for k in labels[:2])and matches['host'][2]<300
 busy,num,host=activity(l,h)
 concurrent.append(dict(client_utc=utc_start,common_overlap_ms=round((high-low)*1000,1),client_gap_ms=g,plain24_gap_ms=matches[labels[0]][2],plain25_gap_ms=matches[labels[1]][2],host_gap_ms=matches['host'][2],active_guests=busy,total_guests=num,host_busy_pct_at_most_active_guest_sample=host))
 for k in labels:
  vals=[t for t in data[k] if l-1<t['wall_us']/1e6<h+1]
  item=dict(client_utc=utc_start,sample=k,N=len(vals))
  for field in ['alu_us','sys_us','mem_us','wall_cost_us']:
   item[field+'_peak']=max(t[field]for t in vals)
   item[field+'_overall_median']=statistics.median(z[field]for z in data[k])
  probe.append(item)
print([(t['client_utc'][11:19],t['client_gap_ms'],t['common_overlap_ms'],t['active_guests'],t['total_guests'])for t in concurrent])
assert len(concurrent)==3
if os.environ.get('INTERIM'):quit()
assert len(ql)>675 and ql[-1]['utc']>right+120
table('timing-overlaps',concurrent)
table('matched-timing-costs',probe)
save('timing-overlap-review',dict(shared_events=len(concurrent),active_threshold='At least 70% of one CPU in guest mode in an overlapping host sample. Neighboring samples are not independent trials.',min_overlap_ms=min(q['common_overlap_ms']for q in concurrent),tested_during_interruptions=False,limits='Post-incident run. The bare guests had a different workload. Sampling includes both scheduled work and time off CPU. Guest real-time clocks have finite alignment accuracy.',cause_confirmed=False,guest_cpu_samples_sha256=sha(qemuf)))
