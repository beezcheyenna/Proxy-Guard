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
import statistics as st
summary=[];details=[]
for series in ('socksSolo','compareSolo','wireSolo'):
 v,=read(o/'campaigns'/series/'progress.json')
 d=o/'runs'/v['ref']/'evidence'
 a=read(d/'traffic-comparison.json')
 old=a['cpu']['before'];off=old['wall']-old['up']
 lan,syn=extract(d/'lan-wire.pcap',off)
 for channel in ('4-tcp','6-tcp'):
  sent={};c=collections.Counter();prior=[]
  for line in (d/(channel+'-new.jsonl')).read_bytes().splitlines():
   z=json.loads(line)
   req=min(x for x in lan[(channel,'new',z['seq'])]if x[1]=='request')
   key=req[2];hist=sent.get(key);h=syn[key]
   delayed=z['ms']>750
   c[delayed,bool(hist)]+=1
   if hist:
    last=round(z['up']-hist,3)
    prior.append(last)
    details.append(dict(series=series,channel=channel,sequence=z['seq'],elapsed_ms=z['ms'],earlier_connection_gap_s=last,over_750ms=delayed))
   sent[key]=z['up']
  print(series,channel,dict(c),len(prior),round(st.median(prior),2)if prior else None)
  summary.append(dict(series=series,channel=channel,new_tcp=sum(c.values()),first_seen_fast=c[False,False],first_seen_over_750ms=c[True,False],seen_before_fast=c[False,True],seen_before_over_750ms=c[True,True]))
if details:table('serial-reuse-intervals',details)
table('serial-reuse',summary)
