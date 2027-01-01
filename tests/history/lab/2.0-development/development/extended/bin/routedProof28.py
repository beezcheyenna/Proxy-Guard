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


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

assert w.name=='verified17' and sha(release/'SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')

rows=[];long=[];expected={'ow24','ow25','im24','im25','is24','is25'};seen=set()
for pth,tag in [(o,'guard28b'),(w.parent/'ga17/artifacts/v14','guard29c')]:
 assert sha(pth/'gnu17-set/SHA256SUMS')==sha(release/'SHA256SUMS')
 for p in sorted((pth/'routed').glob('*-routed'+tag+'-*/manifest.json')):
  m=read(p);e=p.parent/'evidence';finished(m)
  assert m['phase']=='verified'and m['manifest_sha']==sha(release/'SHA256SUMS')and m['route_rc']==0
  assert m['fw'] in expected and m['fw']not in seen
  seen.add(m['fw'])
  for name,path in [('gen.lua',w/'opt/route28/check.lua'),('test.py',w/'opt/route28/test.py'),('base.lua',w.parent/'deliver17/src/package/root/usr/lib/proxy-guard/core.lua')]:
   assert sha(path)==sha(e/name)==m['inputs'][name]
  v=read(e/'result.json')
  assert len(v)==len(set(i['test']for i in v))==29 and sum(i['reloads']for i in v)==120
  for t in v:
   n=t['transmitted_each'];expect=t['expected_open'];rx=t['received']
   assert len(rx)==len(expect)==6 and rx==[n if a else 0 for a in expect]
   row=dict(firmware=m['fw'],run=m['id'],scenario=t['test'],per_flow=n,**dict(zip(['protected_v4','protected_v6','unselected_v4','unselected_v6','local_v4','local_v6'],rx)),reloads=t['reloads'],passed=True,result_sha256=sha(e/'result.json'),manifest_sha256=sha(p))
   if t['reloads']:
    assert expect==[False,False,True,True,True,True]and n==6500 and t['reloads']==40
    long.append(row)
   rows.append(row)
assert seen==expected and len(rows)==174 and len(long)==18
table('forwarding',rows)
summary=dict(firmware_count=len(seen),assertions=len(rows),reloads=sum(r['reloads']for r in long),protected_UDP_sent=sum(2*r['per_flow']for r in long),protected_UDP_arrived=sum(r['protected_v4']+r['protected_v6']for r in long),allowed_UDP_sent=sum(4*r['per_flow']for r in long),allowed_UDP_arrived=sum(r[k]for r in long for k in['unselected_v4','unselected_v6','local_v4','local_v6']),execution='isolated KVM, real nftables, IPv4 and IPv6, three batches per guest: forward only, combined, and with PassWall rules')
save('forwarding',summary);print(summary)
