if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,base64,sys,zlib,struct,os,re,socket,collections
os.chdir(sys.argv[1])
e={x['step']:x['wall']for x in map(json.loads,open('milestones.jsonl'))if 'wall'in x}
windows=[(x['wall'],x['kind'])for x in map(json.loads,open('changes.jsonl'))]
d=json.load(open('cap'))['interfaces']['wqa'];raw=zlib.decompress(base64.b64decode(d['pcap']))
i=24;last={};counts=collections.Counter();examples=[]
while i<len(raw):
 sec,us,n,_=struct.unpack_from('<IIII',raw,i);i+=16;p=raw[i:i+n];i+=n
 t=sec+us/1e6;v=p[14]>>4
 if v==4:off=14+4*(p[14]&15);dest=socket.inet_ntop(2,p[30:34])
 else:off=54;dest=socket.inet_ntop(10,p[38:54])
 sport,port=struct.unpack_from('!HH',p,off)
 if dest not in ('9.9.9.20','2001:4860:99::20') or port!=23456 or b'QA2-beacon-' not in p:continue
 key=(v,sport);tag=p[off+8:].decode()
 if e['delay1-end']<t<e['end-delay1']:
  counts[v,key in last]+=1;examples.append((sport,tag,last.get(key),round(t-e['delay1-end'],3)))
 last[key]=(tag,round(t-e['fail0-end'],3))
print(counts,examples[:12])
