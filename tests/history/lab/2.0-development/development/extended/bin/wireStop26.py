if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')

import datetime,struct
def times(path,keys):
 keyed={};matched=collections.defaultdict(list);points=[]
 with path.open('rb')as f:
  h=f.read(24);assert h[:4]in [b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4']
  order='<'if h[:4]==b'\xd4\xc3\xb2\xa1'else'>'
  ip={1:14,276:20}[struct.unpack_from(order+'I',h,20)[0]]
  while True:
   z=f.read(16)
   if not z:break
   sec,usec,n,size=struct.unpack(order+'IIII',z)
   assert n<=size and n<=192
   a=f.read(n);assert len(a)==n
   if len(a)<ip+40:continue
   ver=a[ip]>>4
   if ver==4:proto=a[ip+9];off=ip+(a[ip]&15)*4
   elif ver==6:proto=a[ip+6];off=ip+40
   else:continue
   if proto not in (6,17) or len(a)<off+(20 if proto==6 else 8):continue
   s,t=struct.unpack_from('!HH',a,off)
   if 23456 not in (s,t):continue
   flow=(ver,proto,t if s==23456 else s);p=off+((a[off+12]>>4)*4 if proto==6 else 8)
   stamp=sec*10**6+usec;rep=s==23456
   if proto==6 and a[off+13]&7:
    points.append((flow,stamp,rep,a[off+13]&7))
   for m in re.finditer(rb'([46]-(?:tcp|udp)):(new|existing):([0-9]{7})',a[p:]):
    key=m[1].decode(),m[2].decode(),int(m[3])
    if key in keys:
     matched[key].append((stamp,rep))
     keyed.setdefault(key,flow)
 timeline=collections.defaultdict(list)
 for flow,stamp,rep,flags in points:
  for k,v in keyed.items():
   if flow==v:timeline[k].append((stamp,rep,flags))
 return matched,timeline
def first(frames,rev):return min([t for t,b in frames if b==rev]or[0])or None
def ms(a,b):return round((a-b)/1000,3) if a and b else ''
records=collections.defaultdict(list)
for r in csv.DictReader((dest/'wire-deadlines.csv').open(encoding='utf-8-sig')):
 if r['all_four_marks']=='False':records[r['run']].append(r)
summary=[]
for tag,g in records.items():
 d=o/'runs'/tag/'evidence'
 idof=lambda x:(x['channel'],x['kind'],int(x['sequence']))
 keys=set(map(idof,g))
 left,state=times(d/'lan-wire.pcap',keys)
 right,response=times(d/'peer-wire.pcap',keys)
 for v in g:
  k=idof(v);send=first(left[k],False);ack=first(left[k],True)
  seen=first(right[k],False);back=first(right[k],True)
  assert [bool(t)for t in (send,seen,back,ack)]==[v[i]=='True'for i in ('sent','peer_received','peer_replied','reply_visible_on_lan')]
  boundary=sorted([s for s,b,z in state[k]if send and s>send and z&2 and not b])
  fl=[(s,b,z)for s,b,z in state[k]if send and s>=send and (not boundary or s<boundary[0])and z&5]
  tx=min([s for s,b,z in fl if not b]or[None])
  rx=min([s for s,b,z in fl if b]or[None])
  row=dict(job=v['job'],run=tag,channel=k[0],stream=k[1],sequence=k[2],result=v['outcome'],elapsed_ms=v['elapsed_ms'],guard_enabled=v['guard_enabled'],landed_at_peer_ms=ms(seen,send),peer_return_ms=ms(back,send),visible_reply_ms=ms(ack,send),client_fin_or_rst_ms=ms(tx,send),router_fin_or_rst_ms=ms(rx,send),client_close_before_peer_receipt=bool(tx and seen and tx<seen),client_close_before_peer_reply=bool(tx and back and tx<back),client_close_before_captured_return=bool(tx and ack and tx<ack),peer_echoed=bool(back),lan_return_observed=bool(ack))
  summary.append(row)
if summary:table('wire-incomplete-order',summary)
data=dict(attempts_analyzed=len(summary),closed_before_peer_receipt=sum(r['client_close_before_peer_receipt']for r in summary),closed_before_peer_reply=sum(r['client_close_before_peer_reply']for r in summary),scope='Only incomplete payload observations in the private echo fixtures. Times are relative to the first tagged payload on the LAN. TCP FIN and RST are observable closure signals. Their order alone cannot establish why a reply was late.')
save('wire-incomplete-summary',data)
print('incomplete',len(summary),'client closed before peer reply',data['closed_before_peer_reply'])
for r in summary[:7]:print(*(r[k]for k in ('job','channel','stream','sequence','elapsed_ms','client_fin_or_rst_ms','landed_at_peer_ms','peer_return_ms','visible_reply_ms')))
