if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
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
import collections,re,struct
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
slow=[];digest=[]
for series in ('socksSolo','compareSolo','wireSolo'):
 r,=read(o/'campaigns'/series/'progress.json')
 base=o/'runs'/r['ref'];m=read(base/'manifest.json')
 assert m['tester_sha256']==sha(w/'src/tests/native_schedule_traffic.py')
 assert r['state']=='passed' and m['powered_off'] and m['stopped'] and m['ok']
 d=base/'evidence'
 info=read(d/'traffic-comparison.json')
 assert info['plugin_disabled']==(series!='socksSolo') and info['reply_deadline_seconds']==2
 assert info['before']['counters']==info['after']['counters'] and not info['nft_monitor']['interval_mentions']
 assert all(y['packets']==0 for y in info['after']['counters'])
 for side in ('lan','peer'):
  assert re.search(r'^(\d+) packets dropped by kernel',(d/(side+'-wire-capture.txt')).read_text(),re.M)[1]=='0'
 (lan,connect),(peer,ext)=inspect_trace(d,info)
 total=0;above=0;holes=0;maxms=0
 for f in sorted(d.glob('[46]-*.jsonl')):
  label,mode=f.stem.rsplit('-',1)
  for line in f.read_bytes().splitlines():
   z=json.loads(line)
   assert not z['error'] and not z['late']
   total+=1;t=(label,mode,z['seq'])
   maxms=max(maxms,z['ms'])
   if not all(set(q[1]for q in bucket[t])=={'request','reply'}for bucket in (lan,peer)):
    holes+=1
   if z['ms']<=750:continue
   above+=1
   assert mode=='new' and label.endswith('tcp')
   row=dict(series=series,enabled=not info['plugin_disabled'],run=m['id'],channel=label,session=mode,sample=z['seq'],client_elapsed_ms=z['ms'])
   for scope,bucket,setup in [('lan',lan,connect),('peer',peer,ext)]:
    req=min(q for q in bucket[t] if q[1]=='request');ack=min(q for q in bucket[t]if q[1]=='reply')
    assert req[2]==ack[2]
    hand=[q for q in setup[req[2]]if req[0]-2.1<=q[0]<=req[0]]
    signs=[q[0]for q in hand if q[1]=='request']
    accepts=[q[0]for q in hand if q[1]=='reply']
    row[scope+'_syn']=len(signs);row[scope+'_syn_ack']=len(accepts)
    row[scope+'_handshake_ms']=round((accepts[-1]-signs[0])*1000,3) if signs and accepts else None
    row[scope+'_payload_to_echo_ms']=round((ack[0]-req[0])*1000,3)
    if scope=='lan':row['before_lan_payload_ms']=round((req[0]-z['up'])*1000,3)
    else:row['before_peer_payload_ms']=round((req[0]-z['up'])*1000,3)
    if scope=='lan':
     assert len(signs)==2 and len(accepts)==1 and .75<signs[1]-signs[0]<1.5 and accepts[0]>=signs[1]
     assert len(set(h[2]for h in hand if h[1]=='request'))==1
     row['time_to_retry_ms']=round((signs[1]-signs[0])*1000,3)
     row['retry_to_first_ack_ms']=round((accepts[0]-signs[1])*1000,3)
     row['same_initial_sequence']=True
    else:
     assert len(signs)==len(accepts)==1
   slow.append(row)
 assert total==sum(k['samples']for k in info['streams']) and above==sum(k['over_750ms']for k in info['streams'])
 own=[s for s in slow if s['series']==series]
 row=dict(series=series,enabled=not info['plugin_disabled'],run=m['id'],total=total,peak_ms=maxms,over_750_ms=above,error=0,missing_capture=holes,launch_sha256=sha(base/'manifest.json'),result_sha256=sha(d/'traffic-comparison.json'),lan_sha256=sha(d/'lan-wire.pcap'),peer_sha256=sha(d/'peer-wire.pcap'))
 digest.append(row)
 print(series,total,above,holes,collections.Counter((t['lan_syn'],t['lan_syn_ack'],t['peer_syn'],t['peer_syn_ack'])for t in own))
 print([(k,round(st.median(s[k]for s in own if s[k]!=None),1))for k in ('lan_handshake_ms','lan_payload_to_echo_ms','before_lan_payload_ms','before_peer_payload_ms','peer_payload_to_echo_ms') if any(s[k]!=None for s in own)])
assert sum(q['missing_capture']for q in digest)==0
assert len(slow)==53 and sum(r['total'] for r in digest)==63421
table('serial-stream-timing',slow)
table('serial-streams',digest)

save('serial-timing-review',dict(requests=sum(r['total']for r in digest),runs=len(digest),over_750ms=len(slow),new_tcp=sum(r['session']=='new' and r['channel'].endswith('tcp')for r in slow),guard_on_count=sum(t['enabled']for t in slow),guard_off_count=sum(not t['enabled']for t in slow),peak_observed_ms=max(z['client_elapsed_ms']for z in slow),time_to_retry_ms=[fun(t['time_to_retry_ms']for t in slow) for fun in (min,st.median,max)],retry_to_ack_ms=[fun(t['retry_to_first_ack_ms']for t in slow)for fun in (min,st.median,max)],payload_to_lan_echo_ms=[fun(t['lan_payload_to_echo_ms']for t in slow)for fun in (min,st.median,max)],deadline_failures=0,same_initial_sequence=True,packet_capture_missing=0,attribution='The delay was observed before the LAN handshake completed, with a repeated SYN in both enabled and disabled runs. The cause of the absent initial response is unresolved.'))
