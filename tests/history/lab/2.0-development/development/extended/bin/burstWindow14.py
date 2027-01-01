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
import struct,statistics
def extract(path,offset=0):
 result=collections.defaultdict(list);syn=collections.defaultdict(list)
 raw=path.read_bytes()
 assert raw[:4] in [b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4']
 fmt='<'if raw[:4]==b'\xd4\xc3\xb2\xa1'else'>'
 pos=24;ip={1:14,276:20}[struct.unpack_from(fmt+'I',raw,20)[0]]
 while pos<len(raw):
  sec,usec,cap,size=struct.unpack_from(fmt+'IIII',raw,pos)
  pos+=16
  pkt=raw[pos:pos+cap];pos+=cap
  ver=pkt[ip]>>4
  if ver==4:proto=pkt[ip+9];off=ip+(pkt[ip]&15)*4
  elif ver==6:proto=pkt[ip+6];off=ip+40
  else:continue
  if proto not in (6,17):continue
  sport,dport=struct.unpack_from('!HH',pkt,off)
  if 23456 not in (sport,dport):continue
  ts=round(sec+usec/1e6-offset,6)
  side='reply' if sport==23456 else 'request'
  pkey=(ver,dport if side=='reply' else sport)
  if proto==6 and pkt[off+13]&2:syn[pkey].append((ts,side,struct.unpack_from('!I',pkt,off+4)[0]))
  payload=pkt[off+((pkt[off+12]>>4)*4 if proto==6 else 8):]
  for m in re.finditer(rb'([46]-(?:tcp|udp)):(new|existing):([0-9]{7})',payload):
   key=(m[1].decode(),m[2].decode(),int(m[3]))
   result[key].append((ts,side,pkey))
 assert pos==len(raw)
 return result,syn
def inspect_trace(d,r):
 old=r['cpu']['before'];off=old['wall']-old['up']
 return [extract(d/(n+'-wire.pcap'),off)for n in ('lan','peer')]

import statistics as st

def jsonl(f):return [json.loads(v) for v in f.read_bytes().splitlines()]
def instance(series,idx):
 r=read(o/'campaigns'/series/'progress.json')[idx]
 assert r['index']==idx and r['args']==['ow24','schedule_traffic','pwx']
 p=o/'runs'/r['ref']
 return p,read(p/'manifest.json')
root,m=instance('wireAlt',0)
d=root/'evidence'
assert not m['ok'] and m['test_rc']==1 and m['failure_phase']=='test' and m['status']==0 and m['powered_off'] and m['stopped'] and m['kvm']['enabled']
assert sha(root/'manifest.json')=='12ea2f01d3ef6ebb445e9867a3a9755f1011169d82ffebd9440a5f2dea4a33a2'
assert sha(d/'traffic-comparison.json')=='313141c5710ed5600fdab0db084732e697f71093612a3e8d5f46681d719d817f'
assert sha(d/'lan-wire.pcap')=='0eab0c4fffc3b057c016d519a1775c20f45051749ee7a3251266135950afbe5d'
assert sha(d/'peer-wire.pcap')=='55bf84a3b88f4d317b42942a2eb3606294d388b6c8fc178e9355bf56049d1a9d'
assert m['tester_sha256']==sha(w/'src/tests/native_schedule_traffic.py') and m['transport']=='vless' and m['workload']=='raised' and m['pace']==1
t=read(d/'traffic-comparison.json')
assert len(t['streams'])==8 and sum(s['failures']for s in t['streams'])==1
assert t['reply_deadline_seconds']==2 and not t['plugin_disabled']
assert not t['nft_monitor']['interval_mentions'] and t['before']['counters']==t['after']['counters']
assert all(i['packets']==0 for i in t['after']['counters'])
for side in ('lan','peer'):assert '0 packets dropped by kernel' in (d/(side+'-wire-capture.txt')).read_text().splitlines()
(lan,hs),(peer,ps)=inspect_trace(d,t)
stream=jsonl(d/'4-tcp-new.jsonl')
x=stream[4];ident=('4-tcp','new',5)
assert x['seq']==5 and x['error']=='deadline' and not stream[5]['error']
request,reply=lan[ident];arrival,sent=peer[ident]
assert request[1]==arrival[1]=='request' and reply[1]==sent[1]=='reply'
assert x['up']<=request[0]<arrival[0]<=sent[0]<reply[0]
assert arrival[0]-request[0]>2 and x['ms']>2000
syn=[a for a in hs[request[2]]if x['up']-.02<a[0]<=request[0]]
assert len(syn)==2 and syn[0][1]=='request' and syn[1][1]=='reply' and syn[1][0]-syn[0][0]<.001

import datetime
def rel_ms(v):return round(v*1000,3)
def utc(v):return datetime.datetime.fromtimestamp(v,datetime.timezone.utc).isoformat(timespec='milliseconds')
anchors=[t[s][part]['wall']-t[s][part]['up'] for s in ('cpu','idle_cpu') for part in ('before','after')]
assert max(anchors)-min(anchors)<.01
anchor=anchors[2];start=anchor+request[0];end=anchor+reply[0]
syn_peer=sorted(v for v in ps[arrival[2]]if request[0]<v[0]<=arrival[0])
assert len(syn_peer)==2 and [r[1]for r in syn_peer]==['request','reply']
def nearby_samples(name):
 rows=jsonl(name)
 hot=[v for v in rows if x['up']-.5<=v['up']<=reply[0]+.5]
 assert hot and all(v['up']>=0 and v['ms']>=0 for v in rows)
 trimmed=[v for v in rows if v['up']<=reply[0]and v['up']+v['ms']/1e3>=x['up']]
 assert trimmed
 return dict(channel=name.stem,overlap_observations=len(trimmed),peak_observed_ms=max(z['ms'] for z in trimmed),
  deadline_misses=sum(bool(z.get('error'))for z in trimmed),peak_gap_ms=rel_ms(max(b['up']-a['up']for a,b in zip(hot,hot[1:]))),
  median_full_ms=round(statistics.median(z['ms'] for z in rows),3),trace_sha256=sha(name))
channels=[nearby_samples(f) for f in sorted(d.glob('[46]-*.jsonl'))]
assert len(channels)==8 and sum(v['deadline_misses']for v in channels)==1
print('overlap',[(v['channel'],v['peak_observed_ms'])for v in channels])
host=w/'logs/host-full-v14.jsonl';measures=[]
with host.open('rb') as lines:
 for raw in lines:
  if not raw.endswith(b'\n'):break
  stamp=float(raw[1:raw.index(b',')])
  if stamp<m['start']-1:continue
  if stamp>m['end']+2:break
  row=json.loads(raw);q=row[-1]
  if m['id']in q:
   assert q[m['id']][0]==m['pid']
   measures.append(row)
assert len(measures)>300
summary=[];history=[]
for before,after in zip(measures,measures[1:]):
 t0,u0,r0,h0,v0=before;t1,u1,r1,h1,v1=after
 diff=u1-u0
 assert 0<diff<1 and abs((t1-t0)-diff)<.01
 change=[b-a for a,b in zip(h0[0],h1[0])]
 delta=sum(change[:8]);assert delta>0
 usage=round(100*(1-sum(change[i]for i in (3,4,7))/delta),2)
 match={k for k in v0.keys()&v1.keys()if v0[k][0]==v1[k][0]}
 cpu={k:sum(y-x for x,y in zip(v0[k][1:3],v1[k][1:3]))/(diff*os.sysconf('SC_CLK_TCK'))for k in match}
 run=m['id'];base={v[0]:v[2]for v in v0[run][-1]}
 delay=max((v[2]-base[v[0]])/1000 for v in v1[run][-1]if v[0]in base)
 history.append(delay)
 if t1<start-5 or t0>end+6:continue
 summary.append(dict(start_utc=utc(t0),end_utc=utc(t1),relative_start_s=round(t0-start,3),relative_end_s=round(t1-start,3),
  duration_s=round(diff,4),observer_read_ms=r1,available_memory_mib=h1[1]//1024,
  cpu_pct=usage,cpu_steal_pct=round(100*change[7]/delta,2),cpu_pressure_pct=round((h1[2][0]-h0[2][0])/(diff*1e4),3),
  swap_in=h1[3][1]-h0[3][1],swap_out=h1[3][2]-h0[3][2],
  overlapping_vm_count=len(cpu),vm_over_70pct_one_core=sum(n>=.70 for n in cpu.values()),
  test_vm_max_thread_queue_time_ms=round(delay,3)))
assert len(summary)>=24
busy=[r for r in summary if r['overlapping_vm_count']>=15 and r['vm_over_70pct_one_core']==r['overlapping_vm_count']]
activity=dict(job='wireAlt/000',run=m['id'],lan_request_guest_utc=utc(start),reply_guest_utc=utc(end),
    guest_wall_anchors_ms_range=rel_ms(max(anchors)-min(anchors)),host_calibration='approximate wall-clock comparison only; guest clock offsets and physical host scheduling are unknown',
    lan_first_data_to_peer_SYN_ms=rel_ms(syn_peer[0][0]-request[0]),from_peer_SYN_to_SYNACK_ms=rel_ms(syn_peer[1][0]-syn_peer[0][0]),
    channels_over_700ms=sum(v['peak_observed_ms']>700 for v in channels),whole_vm_observed_intervals=len(history),
    peak_single_thread_queue_time_per_interval_ms=round(max(history),3),nearby_host_windows=len(summary),nearby_max_cpu_pct=max(v['cpu_pct']for v in summary),
    nearby_all_active_windows=len(busy),nearby_max_vms_over_70pct_one_core=max(r['vm_over_70pct_one_core'] for r in summary),
    nearby_swap_in_pages=sum(v['swap_in']for v in summary),nearby_swap_out_pages=sum(v['swap_out']for v in summary),
    confirmed_cause=False)
print('nearby',len(summary),len(busy),activity['nearby_max_cpu_pct'],max(history))
if os.getenv('INTERIM'):sys.exit(0)
trace=read(o/'campaigns/traceConfirm/progress.json')[0]
assert trace['state']=='passed'
p=o/'runs'/trace['ref'];h=read(p/'manifest.json')
assert h['ok']and h['start']<m['start']<m['end']<h['end'] and h['fw']=='is24' and h['pid']!=m['pid'] and h['kvm']['enabled']
f=p/'evidence/steady/watch-health.jsonl'
raw=jsonl(f);assert raw[0]['wall']<m['start'] and raw[-1]['wall']>m['end']
obs=[(b['wall'],b['since_start']-a['since_start'],b['collection_s'],b['interval'])for a,b in zip(raw,raw[1:])if start-5<=b['wall']<=end+6]
assert len(obs)>8 and all(v[1]>0 and v[2]>=0 for v in obs)
activity.update(nearby_control_vm=h['id'],control_intervals=len(obs),control_record_spacing_median_ms=rel_ms(statistics.median(v[1] for v in obs)),control_record_spacing_max_ms=rel_ms(max(v[1] for v in obs)),control_peak_guest_utc=utc(max(obs,key=lambda v:v[1])[0]),control_trace_sha256=sha(f))
marker=[r for r in obs if start<=r[0]<=end]
assert marker
peak=max(t[2] for t in marker)
costs=sorted(v['collection_s']for v in raw)
activity.update(control_full_recorded_rows=len(raw),control_full_collection_ms_median=rel_ms(statistics.median(costs)),control_full_collection_ms_p99=rel_ms(costs[int(.99*(len(costs)-1))]),control_full_collection_ms_peak=rel_ms(costs[-1]),control_overlap_collection_ms_peak=rel_ms(peak),control_recorded_collections_slower=sum(z>peak for z in costs),control_overlap_max_collection_guest_utc=utc(max(marker,key=lambda r:r[2])[0]),control_overlap_timer_peak_ms=rel_ms(max(t[3]for t in marker)))
print('trace cost',len(costs),activity['control_full_collection_ms_median'],activity['control_full_collection_ms_p99'],activity['control_overlap_collection_ms_peak'],activity['control_recorded_collections_slower'])
print(activity['control_intervals'],activity['control_record_spacing_median_ms'],activity['control_record_spacing_max_ms'],activity['control_peak_guest_utc'])
ind=[dict(end_guest_utc=utc(ts),since_event_s=round(ts-start,4),between_recorded_rows_ms=rel_ms(span),observed_timer_ms=rel_ms(dt),collection_ms=rel_ms(collect)) for ts,span,collect,dt in obs]
table('deadline-adjacent-host',summary);table('deadline-adjacent-observer',ind)
table('deadline-adjacent-streams',channels);save('deadline-adjacent',activity)
