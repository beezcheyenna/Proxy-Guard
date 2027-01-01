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
def completed_long(group):
 yield from campaign(group)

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
def verified_steady_attempts():
 mapping={"extended":["ow24","ow25","im24","im25","is24","is25"]}
 for fi in sorted((o/'campaigns').glob('extendedRepeat24*/progress.json')):
  rep=read(fi)
  assert rep and all(r['args'][0]in mapping['extended']for r in rep)
  assert len({r['args'][0]for r in rep})==len(rep)
  mapping[fi.parent.name]=[r['args'][0]for r in rep]
 selected={};initial={};seen=set()
 for name,expected in mapping.items():
  entries=read(o/'campaigns'/name/'progress.json')
  assert [r['args'][0] for r in entries]==expected
  for r in entries:
   fw=r['args'][0];job=name+'/'+str(r['index']).zfill(3)
   assert r['args']==[fw,'steady_state','pwx'] and r['state']in ('review','passed')
   base=o/'runs'/r['ref'];m=read(base/'manifest.json')
   assert m['id']==r['ref'] and m['id']not in seen and m['fw']==fw and m['kvm']['enabled'] and m['stopped'] and m['status']==0
   assert m['tester_sha256']==sha(w/'opt/proto/extendedState14.py') and m['duration_seconds']==21600
   assert (r['state']=='passed')==m['ok'] and m['ok']==(r['rc']==0)
   if name!='extended':
    assert fw in initial and m['start']>initial[fw] and fw not in selected
   seen.add(m['id'])
   if m['ok']:
    assert fw not in selected and m['powered_off']
    selected[fw]=dict(**r,job=job)
   else:
    assert fw not in selected
    initial[fw]=m['end']
 assert set(selected)==set(mapping['extended'])
 for fw,t in initial.items():assert read(o/'runs'/selected[fw]['ref']/'manifest.json')['start']>t
 return list(selected.values())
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
import sys
action=sys.argv[1]
assert action in ('single','extended')
if action=='single':
 for p in sorted(o.glob('latency/*/manifest.json')):
  m=read(p)
  if m.get('stopped'):check('single',m,p.parent/'evidence/steady')
 if os.getenv('INTERIM'):quit()
 assert len(summary)==6 and len(raw)==2720
 for fw in ('ow24','ow25'):
  assert sorted(z['interval_s']for z in summary if z['firmware']==fw)==[1,15,15]
 assert len({r['run']for r in summary})==6
else:
 for r in verified_steady_attempts():
  if r['args'][0]not in ('ow24','ow25'):continue
  assert r['state']=='passed'
  base=o/'runs'/r['ref']
  m=read(base/'manifest.json')
  assert m['fw']==r['args'][0] and all((base/'evidence/steady'/(side+'-wire.pcap')).stat().st_size>4096 for side in ('lan','peer'))
  assert m['tester_sha256']==sha(w/'opt/proto/extendedState14.py') and m['duration_seconds']==read(base/'evidence/steady/complete.json')['duration_seconds']
  check('extended',m,base/'evidence/steady')
 assert len(summary)==2 and {q['firmware']for q in summary}=={'ow24','ow25'}
 assert all(q['interval_s']==15 and q['seconds']>=21600 for q in summary)
 assert len(raw)==sum(z['seconds']//15*4 for z in summary)
 table('extended-echo-details',raw)
groups=[]
for fw in ('ow24','ow25'):
 for gap in ((1,15)if action=='single'else(15,)):
  for flow in sorted({r['flow'] for r in raw}):
   region=[a for a in raw if a['firmware']==fw and a['interval']==gap and a['flow']==flow]
   fields=dict(firmware=fw,period_s=gap,channel=flow,samples=len(region))
   for key in ('client_elapsed_ms','lan_roundtrip_ms','lan_to_peer_ms','peer_echo_ms','peer_to_lan_ms'):
    vals=[z[key]for z in region]
    assert all(math.isfinite(t) for t in vals)
    fields['median_'+key]=pct(vals,.5);fields['p95_'+key]=pct(vals,.95);fields['p99_'+key]=pct(vals,.99);fields['peak_'+key]=max(vals)
   fields['client_ge_100ms']=sum(v['client_elapsed_ms']>=100 for v in region)
   fields['client_ge_500ms']=sum(v['client_elapsed_ms']>=500 for v in region)
   groups.append(fields)
assert len(groups)==(16 if action=='single'else 8) and sum(g['samples'] for g in groups)==len(raw)
table(action+'-latency-by-channel',groups)
table(action+'-latency-runs',summary)
print('pcap validation',len(summary),'guests',len(raw),'requests',len(groups),'channels by interval')
