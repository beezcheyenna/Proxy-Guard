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
def packet_repeats():
 for row,d,m in campaign('shortPackets',False):
  if row['job']=='shortPackets/001':
   assert row['passed']=='False' and m['test_rc']==1 and m['fw']=='ow25' and m['capture-setup_rc']==m['packet-tools_rc']==0
   path=d/'steady'
   samples=read(path/'samples.json')
   assert len(samples)==49 and all(all(t['wire'].values())for t in samples[:-1])
   a=samples[-1]
   assert 720<a['elapsed']<722 and not any(a['wire'].values())
   assert a['status']['enforcement']=='blocked' and a['status']['permit']['commit']['revocation']
   assert a['status']['fast_watch']['episode']['causes']=={'interruption':True} and a['supervision']['restart_count']==0
   assert read(path/'complete.json')['original_configuration_restored']
   for point in ['lan','peer']:assert (path/(point+'-wire.pcap')).stat().st_size
   continue
  assert row['job']=='shortPackets/000' and row['passed']=='True' and m['fw']=='ow24'
  yield row,d,m
 for row,d,m in campaign('short25Again'):
  assert row['job']=='short25Again/000' and m['fw']=='ow25'
  yield row,d,m
def completed_long(group):
 if group=='shortPackets':
  yield from packet_repeats()
  return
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
proof=[]
for group in ['shortPackets','endurance']:
 for r,d,m in completed_long(group):
  if m['fw'] not in ('ow24','ow25'):continue
  d=d/'steady';data=read(d/'samples.json');trace={}
  for q in data:
   for k,v in q['wire_detail'].items():
    assert v['ok'] and v['token'] not in trace
    trace[v['token']]=k
  rec=dict(firmware=m['fw'],job=r['job'],run=m['id'],tests=len(trace))
  all_complete=set(trace)
  for name in ('lan','peer'):
   p=d/(name+'-wire.pcap')
   cap=extract(p)
   info=(d/(name+'-wire-capture.txt')).read_text()
   drops=int(re.search(r'(\d+) packets dropped by kernel', info)[1])
   seen=0;incomplete=collections.Counter()
   for nonce,channel in trace.items():
    frames=cap.get(nonce,[])
    directions=set(t[1]for t in frames)
    if directions=={'request','reply'}:
     seen+=1
     req=min(t[0]for t in frames if t[1]=='request');ack=max(t[0]for t in frames if t[1]=='reply')
     assert req<=ack
     if name=='lan':
      assert all(e[2]==channel for e in frames)
    else:
     incomplete['+'.join(sorted(directions)) or 'none']+=1
     all_complete.discard(nonce)
   rec[name+'_same_payload_echo']=seen
   rec[name+'_capture_drops']=drops
   rec[name+'_capture_sha256']=sha(p)
   print(r['job'],name,len(trace),seen,drops,dict(incomplete))
  rec['both_complete']=len(all_complete)
  proof.append(rec)
if not os.environ.get('INTERIM'):
 assert len(proof)==4 and sum(t['tests']for t in proof)==4480
 table('endurance-capture',proof)
