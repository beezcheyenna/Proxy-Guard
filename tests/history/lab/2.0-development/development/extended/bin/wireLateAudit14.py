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
rows=[];allframes=0
for f in sorted(d.glob('[46]-*.jsonl')):
 l,k=f.stem.rsplit('-',1)
 frames=jsonl(f)
 allframes+=len(frames)
 for z in frames:
  key=l,k,z['seq']
  assert all({s[1]for s in side[key]}=={'request','reply'}for side in (lan,peer))
  if z['error']:assert key==ident
 window=[z for z in frames if x['up']-.02<=z['up']<reply[0]]
 assert window
 rows.append(dict(channel=l,connections=k,around_event=len(window),highest_ms=round(max(z['ms']for z in window),2),all_frames=len(frames),deadline_misses=sum(bool(z['error'])for z in frames),source_sha256=sha(f)))
assert allframes==sum(s['samples']for s in t['streams']) and len(rows)==8 and sum(r['deadline_misses']for r in rows)==1
gaps=[b['uptime']-a['uptime']for a,b in zip(t['samples'],t['samples'][1:])]
assert not any(p['packets']for s in t['samples'] for p in s.get('counters',[]))
evidence=dict(job='wireAlt/000',run=m['id'],capture_checked=allframes,deadline_misses=1,deadline_s=2,sequence=5,channel='4-tcp',session='new',test_wait_ms=x['ms'],handshake_syn_to_ack_ms=round((syn[1][0]-syn[0][0])*1000,3),lan_to_peer_ms=round((arrival[0]-request[0])*1000,3),peer_processing_ms=round((sent[0]-arrival[0])*1000,3),peer_to_lan_ms=round((reply[0]-sent[0])*1000,3),total_on_wire_ms=round((reply[0]-request[0])*1000,3),reply_captured=True,next_request_passed=True,guard_counter_delta=0,capture_drops=0,highest_sampler_gap_s=round(max(gaps),3),median_sampler_gap_s=round(statistics.median(gaps),3),cause_confirmed=False,trace_sha256=[sha(d/(side+'-wire.pcap'))for side in ('lan','peer')])
print('deadline in ms',x['ms'],'observed',evidence['total_on_wire_ms'],'stage timings',evidence['handshake_syn_to_ack_ms'],evidence['lan_to_peer_ms'],evidence['peer_processing_ms'],evidence['peer_to_lan_ms'],'requests',allframes)
if os.getenv('INTERIM'):sys.exit(0)
matched=[]
for group,i in [('wireReplay',0),('wireFresh',0),('wireReplay',1),('wireReplay',2)]:
 other,y=instance(group,i)
 assert y['ok'] and y['powered_off']and y['stopped'] and y['status']==0 and y['kvm']['enabled'] and y['start']>m['end']
 assert all(m.get(k)==y.get(k)for k in ('base','fw','test','combo','mode','server','transport','workload','pace','tester_sha256'))
 q=read(other/'evidence/traffic-comparison.json')
 assert q['reply_deadline_seconds']==2 and not q['plugin_disabled'] and len(q['streams'])==8 and not any(s['failures']for s in q['streams'])
 matched.append(dict(job=group+'/'+str(i).zfill(3),run=y['id'],samples=sum(s['samples']for s in q['streams']),errors=0,sha256=sha(other/'manifest.json')))
evidence['matched_replays']=matched
table('wire-deadline-window',rows)
save('wire-deadline-review',evidence)
