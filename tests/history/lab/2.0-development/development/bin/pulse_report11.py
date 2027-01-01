if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v11'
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

import math,statistics,datetime as dt
folder=o/'pulse'
def parse(f):return [{k:int(v) for k,v in r.items()}for r in csv.DictReader(f.open())]
def pct(data,p):return sorted(data)[math.ceil(p*len(data))-1]
def dist(rows,k):return [r[k]for r in rows]
def gaps(t,k='up_us'):return [b[k]-a[k]for a,b in zip(t,t[1:])]
def utc(t):return dt.datetime.fromtimestamp(t/1e6,dt.timezone.utc).isoformat(timespec='milliseconds')
def consider(kind,id,path,source,exe,manifest=None):
 x=parse(path)
 assert kind not in samples and len(x)>=1400 and min(gaps(x))>0 and min(gaps(x,'wall_us'))>0
 vm=kind!='host'
 summary=dict(sample=kind,run=id,N=len(x),utc_first=utc(x[0]['wall_us']),utc_last=utc(x[-1]['wall_us']),elapsed_s=round(sum(gaps(x))/1e6,3),monitor_cpu_s=round((x[-1]['self_us']-x[0]['self_us'])/1e6,3),min_available_kib=min(dist(x,'available')) if vm else None,timing_p99_ms=pct(gaps(x),.99)/1000,max_gap_ms=max(gaps(x))/1000,intervals_over_450_ms=sum(t>450000 for t in gaps(x)),meter_sha256=sha(exe),source_sha256=sha(source),times_sha256=sha(path),manifest_sha256=sha(manifest)if manifest else '')
 for k in ('alu_us','sys_us','mem_us','wall_cost_us'):
  vals=dist(x,k);assert min(vals)>=0 and max(vals)>0
  for q,tag in ((.50,'median'),(.99,'p99'),(1,'max')):summary[k+'_'+tag]=pct(vals,q)
 print(kind,len(x),summary['max_gap_ms'],summary['intervals_over_450_ms'],[tuple(summary[k+'_'+v]for v in ('median','p99','max')) for k in ('alu_us','sys_us','mem_us')])
 summaries.append(summary); samples[kind]=x
summaries=[];samples={}
for f in sorted(folder.glob('*/manifest.json')):
 m=read(f)
 if not m.get('stopped') and os.getenv('INTERIM'):continue
 assert m['kvm']['enabled'] and m['status']==0 and m['powered_off'] and m['ok'],m['id']
 exe=w/'opt/proto'/('pulse-'+m['fw'][-2:])
 assert m['meter_sha256']==sha(exe)
 if m['test']=='bare':
  assert P(m['base']).name==m['fw']+'-deps.qcow2'
  for pos in ['start','finish']:assert 'bare-image-confirmed' in (f.parent/('no-pg-'+pos+'.log')).read_text()
  tag=m['fw']+'-bare'
 else:
  assert P(m['base']).name==m['fw']+'-guard.qcow2' and m['combo']=='p2s' and m['test']=='client_pair'
  for part in ['public','web']:
   test=read(f.parent/'evidence/client-pair'/part/'integration.json')
   assert test['ok'] and len(test['checks'])==33
  tag=m['fw']+'-guard-'+m['combo']
 consider(tag,m['id'],f.parent/'evidence/cadence.csv',w/'opt/proto/pulse11.c',exe,f)
consider('host','host',folder/'host.csv',w/'opt/proto/hostpulse11.c',w/'opt/proto/hostpulse11')
if os.getenv('INTERIM'):exit(0)
assert set(samples)=={'ow24-bare','ow25-bare','ow25-guard-p2s','host'}
left=max(x[0]['wall_us']for x in samples.values());right=min(x[-1]['wall_us']for x in samples.values())
assert right-left>=360000000
events=[]
for k,t in samples.items():
 for last,now in zip(t,t[1:]):
  ts=last['wall_us'];te=now['wall_us'];gap=te-ts
  if gap<450000:continue
  item=dict(sample=k,utc_start=utc(ts),utc_end=utc(te),gap_ms=gap/1000,simultaneous_coverage=(ts>=left and te<=right),cpu_ms=(now['self_us']-last['self_us'])/1000)
  # Include intervals in other machines that overlap this gap.
  for other,x in samples.items():
   periods=[(a,b)for a,b in zip(x,x[1:])if a['wall_us']<te and b['wall_us']>ts]
   item[other+'_max_gap_ms']=max((b['up_us']-a['up_us'])/1000 for a,b in periods)if periods else None
   item[other+'_max_wall_cost_ms']=max(max(a['wall_cost_us'],b['wall_cost_us'])/1000 for a,b in periods)if periods else None
  print(k,item['utc_start'][11:23],*[item.get(other+'_max_gap_ms')for other in samples])
  events.append(item)
table('matched-guest-sampling',summaries)
if events:table('matched-guest-pauses',events)
save('matched-guest-results',dict(common_interval_s=(right-left)/1e6,common_start=utc(left),common_end=utc(right),control_guests=2,guard_guests=1,all_guest_fixtures_passed=True,shared_pauses=sum(bool(v['simultaneous_coverage'] and v['sample']=='ow25-guard-p2s' and max(v['ow24-bare_max_gap_ms'],v['ow25-bare_max_gap_ms'])>450) for v in events)))
