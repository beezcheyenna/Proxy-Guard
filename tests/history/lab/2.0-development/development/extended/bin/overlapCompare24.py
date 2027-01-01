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



from traffic_trace import readcap
def loadlines(p):return [json.loads(l)for l in p.read_bytes().splitlines()]
with (dest/'wire-observations.csv').open(encoding='utf-8-sig')as f:index={r['job']:r for r in csv.DictReader(f)}
attempts=[];compare=[]
for f in sorted((o/'campaigns').glob('pairFlow24*Off/progress.json')):
 name=f.parent.name[:-3]
 pair=[]
 for side in ('On','Off'):
  label=name+side
  key=label+'/000'
  if key not in index:
   assert os.getenv('INTERIM')
   continue
  item=index[key];ref=item['run']
  mf=o/'runs'/ref/'manifest.json';m=read(mf);e=mf.parent/'evidence'
  assert item['manifest_sha256']==sha(mf) and m['fw']=='ow25'and m['transport']=='socks' and m['server']=='sing-box'
  a=read(e/'traffic-comparison.json')
  assert a['reply_deadline_seconds']==2 and a['traffic_pace_factor']==1
  enabled=side=='On'
  assert enabled==(not a['plugin_disabled']) and m['workload']==('track' if enabled else 'control')
  assert item['identical_counters']=='True' and item['kernel_count_delta']==item['schedule_changes']=='0'
  if enabled:assert int(item['sampled'])==int(item['sampled_allowing'])>0
  else:assert int(item['sampled'])==int(item['sampled_off'])>0
  wire=readcap(e/'lan-wire.pcap')
  marks=[];probes=[]
  for t in a['streams']:
   for v in loadlines(e/(t['label']+'-'+t['type']+'.jsonl')):
    if t['label'].endswith('udp') and t['type']=='new'and not v['error']and v['ms']<70:
     frames=wire[int(t['label'][0]),v['seq']]
     if frames:marks.append(frames[0][0]-v['up'])
    probes.append(v)
  assert len(probes)==int(item['probes']) and len(marks)>60
  shift=statistics.median(marks)
  times=[(v['up']+shift,v['up']+shift+v['ms']/1e3,v.get('error'),v['ms'])for v in probes]
  assert len([v for v in times if v[2]])==int(item['errors'])
  pair.append((enabled,item,times,shift))
 if len(pair)!=2:continue
 lo=max(min(t[0] for t in z[2])for z in pair)
 hi=min(max(t[1] for t in z[2])for z in pair)
 assert hi-lo>50
 for enabled,r,events,shift in pair:
  sample=[v for v in events if lo<=v[0]and v[1]<=hi]
  assert sample and len(sample)>len(events)/2
  t=dict(group=name,firmware='ow25',job=r['job'],enabled=enabled,run=r['run'],samples=len(events),deadline_misses=int(r['deadline_errors']),all_errors=int(r['errors']),peak_ms=r['peak_ms'],common_seconds=round(hi-lo,3),shared_window_start_epoch=round(lo,3),shared_window_end_epoch=round(hi,3),samples_inside=len(sample),errors_inside=sum(bool(t[2])for t in sample),peak_inside_ms=max(v[3]for v in sample),guarded_observations=int(r['sampled_allowing']),off_observations=int(r['sampled_off']),cpu_peak_near_last_error=r['max_cpu_percent'],manifest_sha256=r['manifest_sha256'])
  attempts.append(t)
  print(r['job'],t['samples'],t['all_errors'],t['common_seconds'],t['samples_inside'],t['errors_inside'])
assert attempts
table('traffic-overlap',attempts)
save('traffic-overlap-scope',dict(pairs=len(attempts)//2,fw='OpenWrt 25 x86_64',duration='Common interval based on first send and last completion in each guest. Only exchanges fully inside both measurement windows enter the shared-window counts.',condition='Separate guests, same SOCKS transport, local sing-box peer, client and rate. One applies the protection schedule and the other is disabled. Processor placement differs, and common-host timing is not a causal test.',matched_time='Median alignment of guest monotonic samples and the packet capture of successful UDP requests below 70 ms.'))
