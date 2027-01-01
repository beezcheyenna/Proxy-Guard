import sys,os,json,base64,struct,zlib,socket,collections,re,hashlib
from pathlib import Path as P
if not __debug__:
 raise SystemExit('Enable Python assertions for capture validation')
if len(sys.argv) != 2:
 raise SystemExit('Specify one trusted, offline fixture directory')
os.chdir(sys.argv[1])
def load(n):return [json.loads(l) for l in P(n+'.jsonl').read_text().splitlines() if l.endswith('}')]
ev={r['step']:r for r in load('milestones')}
rx={r['tag']:r for r in load('arrivals')}
rawtags=collections.defaultdict(dict)
for iface,d in json.loads(P('cap').read_text())['interfaces'].items():
 raw=zlib.decompress(base64.b64decode(d['pcap']));assert hashlib.sha256(raw).hexdigest()==d['sha256'] and not d['truncated']
 i=24
 while i<len(raw):
  sec,us,n,_=struct.unpack_from('<IIII',raw,i);i+=16;p=raw[i:i+n];i+=n
  t=sec+us/1e6;v=p[14]>>4
  if v==4:off=14+4*(p[14]&15);dest=socket.inet_ntop(socket.AF_INET,p[30:34])
  else:off=54;dest=socket.inet_ntop(socket.AF_INET6,p[38:54])
  port=int.from_bytes(p[off+2:off+4],'big')
  if dest not in ('9.9.9.20','2001:4860:99::20') or port not in (8443,23456):continue
  for tag in re.findall(rb'QA2-(?:beacon-\d+-[46]udp|fresh\d+-[46]tcp)',p):rawtags[tag.decode()].setdefault(iface,t)
tx=sorted(load('fresh')+load('beacon'),key=lambda r:r['t0'])
states=load('states')
for k in ev:
 if not k.startswith('begin-'):continue
 name=k[6:]
 if name+'-end' not in ev:continue
 a=ev[name+'-end'];b=ev['end-'+name]
 print(name,'return',a['rc'],'observation',round(b['t']-a['t'],4))
 counts=collections.Counter();examples={}
 for r in tx:
  tag=r['tag']
  if not a['t']<r['t0']<b['t']:continue
  if tag not in rx:continue
  x=rx[tag];m=rawtags[tag]
  if not x['source'].startswith(('10.77.','10.88.0.1','fd77:88:','fd88::1')):continue
  if not all(a['wall']<m.get(i,0)<b['wall'] for i in ('br-lan','wqa')):continue
  if not a['t']<x['t']<b['t']:continue
  counts[tag[-4:]]+=1;examples.setdefault(tag[-4:],(tag,x['source'],round(m['wqa']-a['wall'],5)))
 print(dict(counts),examples)
 print('states',collections.Counter(x['kind'] for x in states if a['t']<x['t']<b['t']))
