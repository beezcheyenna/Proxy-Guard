"""Read the isolated guest captures, matching ICMP echo requests to replies by endpoint, ID and sequence."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter, defaultdict
from ipaddress import ip_address
import struct,json,sys,re,math
from score import write,export
targets={'9.9.9.20':'wan4','2001:4860:99::20':'wan6','10.77.0.1':'gateway4','fd77:88::1':'gateway6'}
def inspect(f,a,b):
 ts=[];proto=Counter();bad=0;flows=defaultdict(list)
 with f.open('rb')as fh:
  h=fh.read(24);assert h[:4] in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1')
  d=1e6 if h[:4]==b'\xd4\xc3\xb2\xa1'else 1e9
  assert struct.unpack_from('<I',h,20)[0]==1
  while True:
   hdr=fh.read(16)
   if not hdr:break
   sec,sub,cap,size=struct.unpack('<IIII',hdr);buf=fh.read(cap)
   if len(buf)!=cap:bad+=1;break
   t=sec+sub/d;ts.append(t)
   if t<a-.1 or t>b+2.8:continue
   if len(buf)<34:continue
   typecode=buf[12:14]
   if typecode==b'\x08\x00':
    v=4;pr=buf[23];s=buf[26:30];dst=buf[30:34];off=14+(buf[14]&15)*4
   elif typecode==b'\x86\xdd'and len(buf)>=54:
    v=6;pr=buf[20];s=buf[22:38];dst=buf[38:54];off=54
   else:continue
   if a<=t<b:proto[f'IPv{v}-'+{1:'ICMP',58:'ICMPv6',6:'TCP',17:'UDP'}.get(pr,str(pr))]+=1
   if pr not in (1,58) or len(buf)<off+8:continue
   typ=buf[off]
   if typ not in (0,8,128,129):continue
   req=typ in (8,128)
   addr=str(ip_address(dst if req else s))
   if addr not in targets:continue
   peer=str(ip_address(s if req else dst))
   ident,seq=struct.unpack_from('!HH',buf,off+4)
   flows[(targets[addr],peer,ident,seq)].append((t,req))
 assert ts
 stats=Counter();unmatched=[]
 for (label,peer,ident,seq),probe in flows.items():
  for i,(t,request)in enumerate(probe):
   if not request or not a<=t<b:continue
   stats[label+'-sent']+=1
   reply=next((x for x,k in probe[i+1:] if not k and x-t<2.8),None)
   if reply is not None:stats[label+'-received']+=1
   else:unmatched.append([label,round(t-a,5),ident,seq])
 return {'frames_all':len(ts),'eligible':dict(proto),'errors':bad,'first_relative_s':round(ts[0]-a,4),'last_relative_s':round(ts[-1]-b,4),'complete_window':ts[0]<=a and ts[-1]>=b,'ICMP':dict(stats),'unanswered':sorted(unmatched,key=lambda x:x[1])}
for case in sys.argv[1:]:
 d=P('runs')/case/'is24/evidence'
 ms=[json.loads(x) for x in (d/'milestones.jsonl').open()]
 a,b=[next(r['wall']for r in ms if r['step']==n)for n in ['natural:start','natural:end']]
 result={}
 for nic in ['lqa','wqa']:
  txt=(d/(nic+'-capture.log')).read_text()

  if case=='r3-A' and nic=='lqa':
   assert not (d/'lqa.pcap').exists() and 'That device is not up' in txt
   result[nic]={'complete_window':False,'unanswered':None,'system_counts':txt.splitlines(),'missing':True}
   print(case,nic,'CAPTURE MISSING',txt.strip())
   continue
  r=inspect(d/(nic+'.pcap'),a,b);r['system_counts']=txt.strip().splitlines()[-4:]
  result[nic]=r;print(case,nic,r['frames_all'],r['complete_window'],r['ICMP'],'unanswered',len(r['unanswered']))
 write(case+'-pcap.json',result)
