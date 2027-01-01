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

assert w.name=='dispatch17' and sha(release/'SHA256SUMS')=='a0393ae0dfe907e3c959e04d2908de85ad4f0d40edc4dd4a3fda54f55d36692c'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')

records=[];fwset=set();ids={'im24','im25','is24','is25','ow24','ow25'}
for p in sorted((o/'dns-wire').glob('*/manifest.json')):
 m=read(p);finished(m)
 assert m['fw']not in fwset and m['fw'] in ids;fwset.add(m['fw'])
 e=p.parent/'evidence';f=e/'dns-result.json'
 assert m['phase']=='verified' and m['route_rc']==0 and m['manifest_sha']==sha(release/'SHA256SUMS')
 assert m['inputs']['gen.lua']==sha(w/'opt/route30/dns.lua')and m['inputs']['test.py']==sha(w/'opt/route30/dns-wire.py')
 rows=read(f);assert len(rows)==216
 assert len({(r['v'],r['protocol'],r['name'],r['stage'])for r in rows})==216
 assert {r['stage']for r in rows}=={'blocked','allowed','revoked'}
 for r in rows:
  assert r['seen']==1 and r['ok'] and r['arrived']==int(r['expected'])
  assert r['expected']==(r['stage']=='allowed' or r['name']in ('direct-local','direct-lan','untracked-local','dnat-local-approved','dnat-lan-approved','same-port-dnat','other-port-local','normal-to-dns','unselected-direct','unselected-redirect'))
  records.append(dict(firmware=m['fw'],run=m['id'],scenario=r['name'],protocol=r['protocol'],IP=r['v'],policy=r['stage'],initial_port=r['port'],post_DNAT_port=r['after_port'],sent=r['seen'],expected=int(r['expected']),received=r['arrived'],passed=r['ok'],sha256=sha(f)))
assert fwset==ids
table('dns-and-ports',records)
proof=dict(firmware=sorted(fwset),tests=len(records),distinct_scenarios=len(set(r['scenario']for r in records)),protocols=['UDP','TCP'],families=[4,6],policy_phases=['blocked','allowed','revoked'],expected_open=sum(t['expected']for t in records),expected_closed=sum(not t['expected'] for t in records),unexpected_results=0,scope='Packet counters before the policy and after the post-DNAT DNS hook. One datagram or TCP connection initiation per case. Isolated addresses and local DNS, proxy ports, translated and untracked flows. Full client traffic is measured separately.')
save('dns-and-ports',proof);print(len(records),proof['expected_open'],proof['expected_closed'])
