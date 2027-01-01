if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,os,json,base64,struct,zlib,socket,collections,re,hashlib,bisect
from pathlib import Path as P
os.chdir(sys.argv[1])
def load(n):
 f=P(n+'.jsonl')
 return [json.loads(l) for l in f.read_text().splitlines() if l.endswith('}')] if f.exists() else []
marks=load('milestones')
ev={r['step']:r for r in marks}
cases=[k[6:]for k in ev if k.startswith('begin-')]
changes=load('changes')
states=load('states')
samples={r['key']:r['paths']for r in load('samples')}
assert not any(re.search('proxy[-_]guard',P(n).read_text(),re.I)for n in ['before','after','nft0'])
assert samples['baselineP']==['proxy']*4 and samples['bypassP']==['direct']*4
rawtags=collections.defaultdict(set);traffic=[];dns=[];web=[];nodes=[]
for cap in ['cap','peer']:
 obj=json.loads(P(cap).read_text());assert not obj['errors']
 for iface,d in obj['interfaces'].items():
  raw=zlib.decompress(base64.b64decode(d['pcap']));assert hashlib.sha256(raw).hexdigest()==d['sha256']
  assert not d['truncated'],iface
  print(iface,d['packets'],end=' ')
  i=24
  while i<len(raw):
   sec,us,n,_=struct.unpack_from('<IIII',raw,i);i+=16;p=raw[i:i+n];i+=n
   t=sec+us/1e6;v=p[14]>>4
   if v==4:off=14+4*(p[14]&15);proto=p[23];dest=socket.inet_ntop(2,p[30:34])
   else:off=54;proto=p[20];dest=socket.inet_ntop(10,p[38:54])
   port=int.from_bytes(p[off+2:off+4],'big')
   if iface=='wqa' and port in (18341,18342):nodes.append((t,port))
   if iface=='wqa' and port==53 and b'\x04zone\x07example\x03net' in p:dns.append(t)
   if iface=='wqa' and port==443 and dest.startswith('9.9.10.'):web.append(t)
   if dest not in ('9.9.9.20','2001:4860:99::20') or port not in (8443,23456):continue
   syn=proto==6 and p[off+13]&2
   if syn or proto==17:traffic.append((t,iface,str(v)+('syn' if syn else 'udp')))
   for tag in re.findall(rb'QA2-(?:beacon-\d+-[46]udp|fresh\d+-[46]tcp|tcp[46]-\d+)',p):
    rawtags[tag.decode()].add(iface)
print()
rx=collections.defaultdict(list)
for r in load('arrivals'):rx[r['tag']].append(r)
tx=sorted(sum([load(k) for k in ('fresh','beacon','tcp4','tcp6')],[]),key=lambda r:r['t0'])
def direct(src):return src.startswith(('10.77.','10.88.0.1','fd77:88:','fd88::1'))
def kind(t):
 idx=bisect.bisect_right([r['t']for r in changes],t)-1
 return changes[idx]['kind'] if idx>=0 else '?'
for name in cases:
 if 'end-'+name not in ev:print(name,'incomplete');continue
 a=ev['begin-'+name];b=ev['end-'+name]
 assert any(k.startswith('pre'+name)and v==['proxy']*4 for k,v in samples.items())
 stats=collections.Counter();proof=[];missing=[]
 for r in tx:
  t=r['t0'];tag=r['tag']
  if not a['t']<=t<b['t']:continue
  stats['sent']+=1
  if not rx[tag]:stats['unseen']+=1;continue
  for x in rx[tag]:
   if direct(x['source']):
    stats['direct']+=1
    if {'wqa','br-lan'}<=rawtags[tag]:
     stats['matched']+=1
     proof.append((tag,round(t-a['t'],4),x['source'],kind(t)))
     stats[x['protocol']+('6' if ':' in x['source'] else '4')]+=1
    else:missing.append(tag)
   elif x['source'] in ('9.9.9.20','2001:4860:99::20'):stats['proxy']+=1
   else:stats['other']+=1
 def within(t):return a['wall']<=t<b['wall']
 wan=collections.Counter(k for t,iface,k in traffic if within(t) and iface=='wqa')
 drops=[x for x in states if a['t']<=x['t']<b['t'] and x['kind']=='drop']
 print(name,round(b['t']-a['t'],2),dict(stats),'wan',dict(wan),'drop',len(drops),'post',samples.get('post'+name))
 print('  ',[(round(x['t']-a['t'],2),x['kind']) for x in changes if a['t']<=x['t']<b['t']],[(k,round(r['t']-a['t'],2),r.get('rc'))for k,r in ev.items() if k.startswith(name+'-')])
 if proof:print('  ',proof[0],proof[-1],'unmatched',missing[:3])
 if name.startswith('nodes'):print('  ports',collections.Counter(p for t,p in nodes if within(t)))
 if P('visits.jsonl').exists():print('  DNS direct packets',sum(map(within,dns)),'HTTPS direct packets',sum(map(within,web)),'visits',collections.Counter(r.get('code',r.get('err'))for r in load('visits') if a['t']<=r['start']<b['t']))
print('all direct incl recovery',sum(direct(x['source']) for r in tx for x in rx[r['tag']]),'complete','finished'in ev)
