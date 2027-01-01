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
def completed_long(group):
 if group!='endurance':
  yield from campaign(group)
  return
 # The full, separately scheduled six-firmware cohort. Keep the earlier cohort in the raw ledger.
 original={m['fw']:(r,d,m)for r,d,m in campaign('endurance',False)}
 repeats=[*campaign('steadyAgain'),*campaign('steadyMore')]
 if not os.getenv('INTERIM'):
  assert len(repeats)==len(original)==6
  assert {v['fw'] for _,_,v in repeats}==set(original)=={'ow24','ow25','im24','im25','is24','is25'}
 for r,d,m in repeats:
  if m['fw'] not in original and os.getenv('INTERIM'):continue
  earlier,_,base=original[m['fw']]
  assert earlier['start_utc']<r['start_utc'] and earlier['run']!=r['run']
  for k in ['fw','mode','test','combo','server','transport','duration_seconds','tester_sha256','base']:
   assert base[k]==m[k],(k,base.get(k),m.get(k))
  assert m['tester_sha256']==sha(w/'opt/proto/endurance11.py')
  yield r,d,m

import collections,re,struct
def extract(path,offset=0):
 result=collections.defaultdict(list)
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
  payload=pkt[off+((pkt[off+12]>>4)*4 if proto==6 else 8):]
  for match in re.finditer(rb'[a-f0-9]{24}',payload):
   key=match.group().decode()
   result[key].append((sec+usec/1e6,'reply' if sport==23456 else 'request',('tcp'if proto==6 else'udp')+str(ver)))
 assert pos==len(raw)
 return result

import statistics,math
summary=[];raw=[]
def pct(z,f):return round(sorted(z)[int(math.ceil(len(z)*f))-1],3)
def check(g,m,d):
 a=read(d/'samples.json')
 c=read(d/'complete.json')
 assert m['ok'] and m['stopped'] and m['powered_off'] and m['status']==0 and m['kvm']['enabled'] and m['fw'] in ('ow24','ow25') and m['server']=='sing-box'
 assert c['ok'] and c['original_configuration_restored'] and not c.get('capture_error') and not c.get('cleanup_error')
 gap=m.get('period',15)
 if g=='single':
  assert m['tester_sha256']==sha(w/'opt/proto/retention1.py') and c['duration_seconds']==300
 assert len(a)==c['duration_seconds']//gap
 captures={}
 for path in ('lan','peer'):
  f=d/(path+'-wire.pcap')
  captures[path]=extract(f)
  assert re.search(r'^(\d+) packets dropped by kernel',(d/(path+'-wire-capture.txt')).read_text(),re.M)[1]=='0'
 run=[]
 for sample in a:
  assert len(sample['wire_detail'])==4
  for category,detail in sample['wire_detail'].items():
   assert detail['ok']and sample['wire'][category]
   t={}
   for path,records in captures.items():
    for direction in ('request','reply'):
     packets=[p[0] for p in records.get(detail['token'],[]) if p[1]==direction]
     assert packets,(m['id'],sample['elapsed'],category,path,direction)
     t[path+direction]=min(packets)
   delta=lambda a,b:round((t[b]-t[a])*1000,3)
   end=round((detail['finished']-detail['started'])*1000,3)
   run.append(dict(firmware=m['fw'],run=m['id'],group=g,elapsed_s=round(sample['elapsed'],3),interval=gap,flow=category,client_elapsed_ms=end,lan_to_peer_ms=delta('lanrequest','peerrequest'),peer_echo_ms=delta('peerrequest','peerreply'),peer_to_lan_ms=delta('peerreply','lanreply'),lan_roundtrip_ms=delta('lanrequest','lanreply')))
 raw.extend(run)
 times=[v['client_elapsed_ms'] for v in run]
 early=[v['client_elapsed_ms'] for v in run if 13<v['elapsed_s']<18]
 assert early
 summary.append(dict(firmware=m['fw'],run=m['id'],group=g,seconds=c['duration_seconds'],interval_s=gap,probes=len(run),over_100ms=sum(t>=100 for t in times),over_500ms=sum(t>=500 for t in times),p50_ms=pct(times,.50),p95_ms=pct(times,.95),p99_ms=pct(times,.99),max_ms=max(times),max_around_15s_ms=max(early),data_sha256=sha(d/'samples.json'),lan_pcap=sha(d/'lan-wire.pcap'),peer_pcap=sha(d/'peer-wire.pcap')))
 print(g,m['fw'],len(times),pct(times,.95),max(times),max(early))
rechecks=list(csvs('short-capture-reruns'))
assert len(rechecks)==2 and {c['firmware'] for c in rechecks}=={'ow24','ow25'}
for group in ('shortPackets','short25Again'):
 for r,e,m in campaign(group,False):
  if r['job']not in {c['job']for c in rechecks}:continue
  assert r['passed']=='True' and m['pcap_mode']and m['packet-tools_rc']==m['capture-setup_rc']==0
  assert read(e/'steady/complete.json')['duration_seconds']==1200
  check('short-capture',m,e/'steady')
for k in ('endurance',):
 for r,e,m in completed_long(k):
  if m['fw'] in ('ow24','ow25'):check(k,m,e/'steady')
for p in sorted(o.glob('latency/*/manifest.json')):
 m=read(p)
 if m.get('stopped'):check('single',m,p.parent/'evidence/steady')
if not os.getenv('INTERIM'):
 assert len(summary)==10 and len(raw)==7200
 table('latency-verified',summary);table('latency-echoes',raw)
