if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import struct,re,json,os,sys,collections,ipaddress
from pathlib import Path as P
out=P(os.environ['out'])
def readcap(file):
 data=file.read_bytes()
 endian='<'if data[:4]==b'\xd4\xc3\xb2\xa1'else'>'
 assert data[:4]in[b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4']
 typ=struct.unpack_from(endian+'I',data,20)[0]
 pos=24;off={1:14,276:20}[typ]
 frames=collections.defaultdict(list)
 while pos<len(data):
  ts,us,n,length=struct.unpack_from(endian+'IIII',data,pos)
  p=data[pos+16:pos+16+n];pos+=16+n
  if p[off]>>4==4:
   if p[off+9]!=17:continue
   index=off+4*(p[off]&15)
  else:
   if p[off]>>4!=6 or p[off+6]!=17:continue
   index=off+40
  s,d,ln=struct.unpack_from('!HHH',p,index)
  payload=p[index+8:index+ln]
  m=re.fullmatch(b'([46])-udp:new:([0-9]{7})',payload)
  if m:
   key=(int(m[1]),int(m[2]))
   frames[key].append((ts+us/1e6,s,d))
 assert pos==len(data)
 return frames
def trial(d,verbose=False):
 data=json.loads((d/'traffic-comparison.json').read_text())
 lan=readcap(d/'lan-wire.pcap');peer=readcap(d/'peer-wire.pcap')
 result={}
 for family in [4,6]:
  seq=[json.loads(l)for l in (d/(str(family)+'-udp-new.jsonl')).read_text().splitlines()]
  counts=collections.Counter();opened={};missing=[]
  for row in seq:
   key=family,row['seq'];a,b=lan[key],peer[key]
   failed=row['error']!=None
   if not a:counts['no_lan']+=1;continue
   t,s,port=a[0];assert port==23456
   dup=s in opened
   k='reused' if dup else 'unique'
   counts[k+('_fail'if failed else '_ok')]+=1
   if failed:
    counts[f'lan_{len(a)}_peer_{len(b)}']+=1
    missing.append((s,round(row['up'],2),round(t-opened[s],2)if dup else None,len(a),len(b)))
   opened[s]=t
  result[family]=dict(counts)
  if verbose:print(family,len(seq),counts,missing[:4])
 return result
if __name__=='__main__':
 for d in sorted(out.glob('runs/*-schedule_traffic-*/evidence')):
  if not (d/'traffic-comparison.json').is_file():continue
  print(d.parent.name)
  trial(d,True)
