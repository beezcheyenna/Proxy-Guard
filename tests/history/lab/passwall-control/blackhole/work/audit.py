if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,sys,struct,socket,base64,zlib,collections,os
from pathlib import Path
os.chdir(sys.argv[1])
def rows(n):return [json.loads(s) for s in Path(n+'.jsonl').read_text().splitlines()]
events={x['step']:x for x in rows('milestones')}
arrival=collections.defaultdict(list)
for a in rows('arrivals'):arrival[a['tag']].append(a)
cap=json.load(open('capture'))
assert not cap['errors']
packets=[]
for iface,data in cap['interfaces'].items():
 print(iface,data['packets'],data['truncated'])
 raw=zlib.decompress(base64.b64decode(data['pcap']))
 i=24
 while i<len(raw):
  sec,us,n,_=struct.unpack_from('<IIII',raw,i);i+=16;b=raw[i:i+n];i+=n
  v=b[14]>>4
  if v==4:off=14+4*(b[14]&15);proto=b[23];dest=socket.inet_ntop(2,b[30:34])
  else:off=54;proto=b[20];dest=socket.inet_ntop(10,b[38:54])
  if dest not in ['9.9.9.20','2001:4860:99::20']:continue
  port=int.from_bytes(b[off+2:off+4],'big')
  if port not in [8443,23456]:continue
  if proto==6 and not (b[off+13]&2):continue
  packets.append((sec+us/1e6,iface,str(v)+('syn' if proto==6 else 'udp')))
for flag in [f for f in '01' if 'begin'+f in events]:
 a=events['begin'+flag];b=events['end'+flag]
 print(flag,a,b,b['t']-a['t'])
 print(collections.Counter((iface,k)for t,iface,k in packets if a['wall']<=t<b['wall']))
 for name in ['fresh','beacon','tcp4','tcp6']:
  counts=collections.Counter();direct=[]
  for r in rows(name):
   if not a['t']<=r['t0']<b['t']:continue
   v=r.get('version',r.get('v',name[-1]))
   arr=arrival[r['tag']]
   if not arr:counts[v,'unseen']+=1
   for x in arr:
    counts[v,x['source']]+=1
    if x['source'].startswith('fd77:88:') or x['source'] in ['10.77.0.2','fd77:88::2','10.88.0.1']:direct.append((r['tag'],r['t0']-a['t']))
  print(name,counts,direct[:1],direct[-1:])
