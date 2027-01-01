if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v10'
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
  for m in re.finditer(rb'([46]-(?:tcp|udp)):(new|existing):([0-9]{7})',payload):
   key=(m[1].decode(),m[2].decode(),int(m[3]))
   result[key].append((round(sec+usec/1e6-offset,6),'reply' if sport==23456 else 'request'))
 assert pos==len(raw)
 return result
def inspect_trace(d,r):
 old=r['cpu']['before'];off=old['wall']-old['up']
 return [extract(d/(n+'-wire.pcap'),off)for n in ('lan','peer')]
def census(r,d,m):
 info=read(d/'traffic-comparison.json');s,p=inspect_trace(d,info);gaps=collections.Counter();counts=0;late=[];elapsed=[];fail=[]
 for f in sorted(d.glob('[46]-*.jsonl')):
  rows=[json.loads(l) for l in f.read_text().splitlines()]
  l,k=f.stem.rsplit('-',1)
  for i,x in enumerate(rows):
   key=l,k,x['seq']; counts+=1
   if x['error']:fail.append(key)
   for which,bucket in [('lan',s),('peer',p)]:
    types={v for t,v in bucket[key]}
    if types!={'request','reply'}:
     gaps[which+'-'+('both'if not types else ('request' if 'reply'in types else 'reply'))]+=1
     late.append(round(rows[-1]['up']-x['up'],4))
     if x.get('error'):gaps[which+'_gap_on_error']+=1
 return dict(job=r['job'],fw=m['fw'],params=r['parameters'],server=m.get('server','xray'),mode=m.get('transport','socks'),capacity=m.get('workload'),tally=counts,errors=len(fail),partial=sum(gaps.values()),missing=dict(gaps),first_gap_s_before_stream_end=max(late,default=None),last_gap_s_before_stream_end=min(late,default=None))
rows=[]
for r in csvs('cases'):
 if r['test']!='schedule_traffic' or not r['run']:continue
 d=o/'runs'/r['run']
 if not (d/'evidence/traffic-comparison.json').exists():continue
 v=census(r,d/'evidence',read(d/'manifest.json'));rows.append(v)
 print(v['job'],v['capacity'],v['tally'],v['errors'],v['partial'],v['missing'],v['first_gap_s_before_stream_end'])
save('traffic-capture-coverage',rows)
