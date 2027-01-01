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

def jsonl(f):return [json.loads(v) for v in f.read_bytes().splitlines()]
def changes(rows):
 delta=collections.Counter()
 for _,values in rows:delta.update(values)
 return dict(sorted((k,v)for k,v in delta.items() if v))
arr=[];record=[];sidecounter=[]
file=w/'logs/during-vlessWatch-v14.jsonl'
for manifest in sorted((o/'vless-observations').glob('*/manifest.json')):
 m=read(manifest)
 if os.getenv('INTERIM')and not m.get('stopped'):continue
 assert m['kvm']['enabled'] and m['stopped'] and m['powered_off'] and m['ok'] and m['status']==0 and m['test_rc']==0,m['id']
 assert m['tester_sha256']==sha(w/'src/tests/native_schedule_traffic.py')
 assert m['network_observer_sha256']==sha(w/'opt/proto/passiveNetwork14.py')
 assert m['test']=='schedule_traffic'and m['combo']=='pwx' and m['transport']=='vless' and m.get('server','xray')=='xray'
 d=manifest.parent/'evidence';fn=d/'traffic-comparison.json';t=read(fn)
 assert t['reply_deadline_seconds']==2 and t['plugin_disabled']==(m['workload']=='disabled') and t['traffic_pace_factor']==1
 assert t['before']['counters']==t['after']['counters'] and not t['nft_monitor']['interval_mentions']
 assert all(y['packets']==0 for y in t['after']['counters'])
 b=t['before']['uptime'];e=t['after']['uptime']
 assert m['workload'] in ('raised','disabled') and m['pace']==1
 assert '0 packets dropped by kernel' in (d/'proxy-trace.log').read_text().splitlines()
 hdr=d/'proxy.pcap'
 assert hdr.stat().st_size>4096
 enabled=not t['plugin_disabled']
 key=dict(firmware=m['fw'],enabled=enabled,run=m['id'])
 counters={}
 for scope in ('main','pglan','pgwan'):
  f=d/('stats-'+scope+'.jsonl');net=jsonl(f)
  assert net[0][0]<=b<e<=net[-1][0] and len(net)>=240
  assert all(0<s[0]-r[0]<1.5 for r,s in zip(net,net[1:]))
  assert 'Tcp.InSegs' in net[0][1] and 'Tcp.OutSegs' in net[0][1]
  sample=[r for r in net if b<=r[0]<=e]
  counters[scope]=sample
  delta=changes(sample)
  sidecounter.append(dict(**key,scope=scope,changes=delta,samples=len(net),active_samples=len(sample),source_sha256=sha(f)))
  print(m['fw'],enabled,scope,{k:v for k,v in delta.items() if any(term in k.lower()for term in ['drop','retrans','syn','paws','fail','error','overflow','timeouts','abort'])})
 for side in ('lan','peer'):
  assert re.search(r'^(\d+) packets dropped by kernel',(d/(side+'-wire-capture.txt')).read_text(),re.M)[1]=='0'
 (lan,syna),(peer,synb)=inspect_trace(d,t)
 n=above=issues=retry=partial=0;counts=collections.Counter()
 for f in sorted(d.glob('[46]-*.jsonl')):
  label,kind=f.stem.rsplit('-',1)
  for z in jsonl(f):
   n+=1;flag=bool(z['late']or z['error'])
   if flag:issues+=1
   counts[label,kind]+=1
   ident=(label,kind,z['seq'])
   if not all({r[1]for r in region[ident]}=={'request','reply'} for region in [lan,peer]):
    partial+=1
    if z['ms']<=750:continue
   if z['ms']<=750 and not flag:continue
   above+=1
   row=dict(**key,channel=label,session=kind,sequence=z['seq'],elapsed_ms=z['ms'],error=flag,lan_syn=None,lan_syn_ack=None,lan_retry_gap_ms=None,echo_ms=None,same_sequence=False)
   if label.endswith('tcp') and kind=='new' and lan[ident]:
    req=min(y for y in lan[ident] if y[1]=='request')
    ack=min(y for y in lan[ident]if y[1]=='reply')
    hs=[y for y in syna[req[2]]if req[0]-2.2<=y[0]<=req[0]]
    a=[v for v in hs if v[1]=='request'];b1=[v for v in hs if v[1]=='reply']
    row.update(lan_syn=len(a),lan_syn_ack=len(b1),echo_ms=round(1000*(ack[0]-req[0]),3))
    if len(a)>1:
     row.update(lan_retry_gap_ms=round(1000*(a[1][0]-a[0][0]),3),same_sequence=len(set(v[2]for v in a))==1)
     if row['same_sequence']:retry+=1
   record.append(row)
 assert n==sum(v['samples']for v in t['streams']) and len(counts)==len(t['streams'])==8
 assert issues==sum(v['failures']for v in t['streams'])==0
 assert above==sum(v['over_750ms']for v in t['streams'])
 print('counts',m['fw'],enabled,n,above,retry,issues,partial)
 arr.append(dict(**key,tcp_headers_sha256=sha(hdr),streams=8,requests=n,delayed_750ms=above,delayed_with_SYN_retry=retry,connections_4=counts['4-tcp','new'],connections_6=counts['6-tcp','new'],timeouts=issues,partial_capture=partial,interval_updates=t['nft_monitor']['interval_mentions'],guard_drops=0,manifest_sha256=sha(manifest),traffic_sha256=sha(fn),lan_sha256=sha(d/'lan-wire.pcap'),peer_sha256=sha(d/'peer-wire.pcap')))
if os.getenv('INTERIM'):quit()
assert len(arr)==6 and collections.Counter((t['firmware'],t['enabled'])for t in arr)==collections.Counter({(fw,v):(2 if fw=='ow24'else 1) for fw in ('ow24','ow25') for v in (True,False)})
assert len(sidecounter)==18
monitor=jsonl(file)
assert not monitor[0]['q'] and not monitor[-1]['q']and max(len(z['q'])for z in monitor)==1
assert {v[1]for z in monitor for v in z['q']}=={r['run']for r in arr}
assert sum(q['partial_capture']for q in arr)==0
table('vless-activity',arr)
if record:table('vless-delays',record)
save('vless-counters',dict(guests=len(arr),driver_sha256=sha(w/'bin/watchVless14.py'),observer_sha256=sha(w/'opt/proto/passiveNetwork14.py'),host_sha256=sha(file),metrics=sidecounter))
