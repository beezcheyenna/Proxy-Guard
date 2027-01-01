import sys,os,json,base64,struct,zlib,socket,collections,re,hashlib
from pathlib import Path as P
if not __debug__:
 raise SystemExit('Enable Python assertions for capture validation')
if len(sys.argv) != 2:
 raise SystemExit('Specify one trusted, offline fixture directory')
os.chdir(sys.argv[1])
def rows(n):return list(map(json.loads,open(n+'.jsonl')))
a={x['tag']:x for x in rows('arrivals') if x['tag'].startswith('QA2-fixed')}
tags=collections.defaultdict(set)
for name in ['cap','peer']:
 for iface,d in json.loads(P(name).read_text())['interfaces'].items():
  raw=zlib.decompress(base64.b64decode(d['pcap']));assert hashlib.sha256(raw).hexdigest()==d['sha256'] and not d['truncated']
  i=24
  while i<len(raw):
   sec,us,n,_=struct.unpack_from('<IIII',raw,i);i+=16;p=raw[i:i+n];i+=n
   if b'QA2-fixed-' not in p:continue
   off=14+4*(p[14]&15) if p[14]>>4==4 else 54
   sport,port=struct.unpack_from('!HH',p,off)
   if port==23456:tags[p[off+8:].decode()].add((iface,sport))
out=collections.Counter()
for x in rows('fixed'):
 tag=x['tag'];r=a.get(tag,{});src=r.get('source','')
 path='proxy' if src in ('9.9.9.20','2001:4860:99::20') else 'direct' if src.startswith(('10.88.0.1','fd77:88:')) else 'unknown'
 proof=('br-lan',x['sourceport']) in tags[tag] and any(k==('lo' if path=='proxy' else 'wqa')for k,p in tags[tag])
 out[x['phase'].split('fail')[0],path,proof]+=1
 print(tag,src,x['ok'],sorted(tags[tag]))
print(out)
