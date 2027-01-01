if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import itertools,json,hashlib,zlib,sys,base64,struct,socket,collections,re
from pathlib import Path
p=Path(sys.argv[1])
def rows(n):return [json.loads(l)for l in (p/(n+'.jsonl')).read_text().splitlines() if l.endswith('}')]
assert json.loads((p.parent.parent/'case.json').read_text())['result']=='executed'
s=rows('states')
spans=[]
for k,g in itertools.groupby(s,lambda x:x['kind']):
 r=list(g)
 if k=='drop':spans.append((r[0]['wall'],r[-1]['wall']))
log=(p/'pw.log').read_text()
print('observed drop spans',len(spans),'PassWall log switches',log.count('Switched nftables proxy rules to blackhole'),'startup failures',log.count('failed to start'))
print('sampled duration',[round(b-a,3)for a,b in spans])
counts=[collections.Counter() for _ in spans];total=collections.Counter()
cap=json.loads((p/'cap').read_text());assert not cap['errors']
for iface in ['br-lan','wqa']:
 d=cap['interfaces'][iface]
 raw=zlib.decompress(base64.b64decode(d['pcap']));assert hashlib.sha256(raw).hexdigest()==d['sha256'] and not d['truncated']
 i=24
 while i<len(raw):
  sec,us,n,_=struct.unpack_from('<IIII',raw,i);i+=16;b=raw[i:i+n];i+=n
  t=sec+us/1e6;v=b[14]>>4
  if v==4:off=14+4*(b[14]&15);dest=socket.inet_ntop(2,b[30:34])
  else:off=54;dest=socket.inet_ntop(10,b[38:54])
  port=int.from_bytes(b[off+2:off+4],'big')
  if dest not in ('9.9.9.20','2001:4860:99::20') or port not in (8443,23456):continue
  total[iface]+=1
  for j,(a,c) in enumerate(spans):
   if a<t<c:counts[j][(iface,v,port)]+=1
print('whole capture:',dict(total))
print('drop spans:',dict(sum(counts,collections.Counter())))
print('four streams seen in every span',all(all(c[('br-lan',v,port)] for v in [4,6] for port in [8443,23456])for c in counts))
print('sample paths',[(x['key'],x['paths'])for x in rows('samples')if x['key'].startswith('post')])
