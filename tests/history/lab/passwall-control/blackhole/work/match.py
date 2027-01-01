if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,sys,struct,socket,base64,zlib,collections,os,re
from pathlib import Path
os.chdir(sys.argv[1])
def rows(n):return [json.loads(s) for s in Path(n+'.jsonl').read_text().splitlines()]
events={x['step']:x for x in rows('milestones')}
flag=next(k[-1] for k in events if k.startswith('begin'))
a=events['begin'+flag];b=events['end'+flag]
arr={x['tag']:x['source'] for x in rows('arrivals')}
tags={}
for iface,data in json.load(open('capture'))['interfaces'].items():
 raw=zlib.decompress(base64.b64decode(data['pcap']));i=24
 while i<len(raw):
  sec,us,n,_=struct.unpack_from('<IIII',raw,i);i+=16;p=raw[i:i+n];i+=n
  if not a['wall']<=sec+us/1e6<b['wall']:continue
  off=14+4*(p[14]&15) if p[14]>>4==4 else 54
  if int.from_bytes(p[off+2:off+4],'big') not in [8443,23456]:continue
  for tag in re.findall(rb'QA2-(?:beacon-\d+-[46]udp|fresh\d+-[46]tcp|tcp[46]-\d+)',p):
   tags.setdefault(tag.decode(),set()).add(iface)
for name in ['fresh','beacon','tcp4','tcp6']:
 out=collections.Counter()
 for r in rows(name):
  if not a['t']<=r['t0']<b['t']:continue
  tag=r['tag'];v=r.get('version',r.get('v',name[-1]));src=arr.get(tag,'')
  path='missing' if not src else 'proxy' if src in ['9.9.9.20','2001:4860:99::20'] else 'direct' if src.startswith(('10.77.','fd77:88:')) else 'unknown'
  out[v,path]+=1
  if path=='direct' and {'br-lan','wqa'}<=tags.get(tag,set()):out[v,'matched']+=1
 print(name,out)
print('dropped', [x['rule'] for x in rows('state') if ' drop' in x['rule']][-1:])
print('samples',[(x['key'],x['paths'])for x in rows('samples')])
