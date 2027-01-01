if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v11'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

from collections import Counter
out=[]
for row,d,m in campaign('dualUDP'):
 assert m['test']=='udp_retry' and m['transport']=='socks' and m['combo']=='pws' and m['server']=='sing-box'
 peer=(d/'peer-list.log').read_text()
 assert sha(w/'src/tests/native_udp_retry.py') in peer
 assert all(re.search(':'+port+r'\s.*LISTEN\s+\d+/sing-box',peer) for port in ('1070','18080'))
 obj=read(d/'udp-retry.json')
 for name,explain,n in [('normal','passed',1),('retry','passed',2),('late','passed',2),('invalid','dns_response',1),('lost','udp_reply',2),('recovered','passed',1)]:
  r=obj['probes'][name]
  a=[v for v in obj['received'] if v[0]==name]
  assert len(a)==r['attempts']==r['associations']==n and r['code']==explain and r['ok']==(explain=='passed')
  assert bool(r.get('timed_out'))==(name=='lost')
  assert 0<=(1900 if name=='lost' else 0)<=r['milliseconds']<2200
  if n==2:
   assert a[0][3]==a[1][3] and a[0][2]<a[1][2] and 0<r['timeouts'][0]<=1001 and sum(r['timeouts'])<=2010
  out.append(dict(job=row['job'],firmware=row['firmware'],client='PassWall sing-box',server='sing-box',scenario=name,code=r['code'],elapsed_ms=r['milliseconds'],sent=r['attempts'],received=len(a),transaction_id_consistent=len(set(x[3] for x in a))==1,sha256=sha(d/'udp-retry.json')))
assert Counter(r['firmware'] for r in out)=={'ow24':12,'ow25':12}
table('udp-retries',out)
print(len(out),'UDP cases,',sum(r['received']for r in out),'observed requests')
