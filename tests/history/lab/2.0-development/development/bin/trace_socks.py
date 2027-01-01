if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,struct,re,ipaddress,collections
from traffic_trace import *
def audit(d):
 file=d/'proxy.pcap'
 captures=collections.defaultdict(list)
 data=file.read_bytes();pos=24
 typ=struct.unpack_from('<I',data,20)[0]
 assert data[:4]==b'\xd4\xc3\xb2\xa1' and typ==1
 count=0
 while pos<len(data):
  ts,us,n,length=struct.unpack_from('<IIII',data,pos)
  p=data[pos+16:pos+16+n];pos+=16+n
  ip=14
  if p[ip]>>4!=4 or p[ip+9]!=17:continue
  i=ip+(p[ip]&15)*4
  sd='.'.join(str(b)for b in p[ip+12:ip+16])
  dst='.'.join(str(b)for b in p[ip+16:ip+20])
  s,l,ln=struct.unpack_from('!HHH',p,i)
  payload=p[i+8:i+ln]
  m=re.search(b'([46])-udp:new:([0-9]{7})',payload)
  if m:
   key=(int(m[1]),int(m[2]))
   captures[key].append((ts+us/1e6,s,l,sd,dst))
   count+=1
 assert pos==len(data)
 lan=readcap(d/'lan-wire.pcap');peer=readcap(d/'peer-wire.pcap')
 fails=[];success=[];ports=collections.defaultdict(list);types=collections.Counter()
 for family in (4,6):
  rows=[json.loads(s)for s in (d/(str(family)+'-udp-new.jsonl')).read_text().splitlines()]
  for a in rows:
   key=family,a['seq']
   f,g,h=lan[key],captures[key],peer[key]
   if not f:print('no LAN',key);continue
   label=f'{len(f)} LAN {len(g)} SOCKS {len(h)} PEER'
   if g:
    ports[g[0][2]].append(key)
    assert all(b[4]=='10.88.0.2' or b[3]=='10.88.0.2'for b in g)
   types[('fail' if a['error'] else 'ok',label)]+=1
   if a['error']:fails.append(key)
   else:success.append(key)
 collisions=collections.Counter()
 for k in fails+success:
  g=captures[k]
  if g:collisions[('fail' if k in fails else 'ok',len(ports[g[0][2]]))]+=1
 print(d.parent.name,types,collisions)
 for k in fails[:3]:
  g=captures[k];print(k,lan[k][0][1],[(round(x[0]-lan[k][0][0],4),x[1],x[2])for x in g],ports[g[0][2]] if g else [])
 return dict(summary={k[0]+' '+k[1]:v for k,v in types.items()},shared_port={k[0]+' '+str(k[1]):v for k,v in collisions.items()})
if __name__=='__main__':
 for f in sorted(out.glob('runs/*-schedule_traffic-*/evidence/proxy.pcap')):
  if (f.parent/'traffic-comparison.json').is_file():audit(f.parent)
