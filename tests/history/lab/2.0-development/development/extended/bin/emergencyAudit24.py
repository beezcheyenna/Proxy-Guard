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


import ast,socket,types
test=w/'src/tests/native_schedule_traffic.py'
body=ast.parse(test.read_text())
use=[n for n in body.body if isinstance(n,ast.FunctionDef) and n.name=='receive' or isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='REPLY_TIMEOUT']
assert len(use)==2
now=0.
module={'socket':socket,'time':types.SimpleNamespace(monotonic=lambda:now)}
exec(compile(ast.Module(body=use,type_ignores=[]),str(test),'exec'),module)
assert module['REPLY_TIMEOUT']==2
a=read(o/'campaigns/life/progress.json')[27]
assert a['args']==['ow25','active_uninstall']and a['state']=='review'
b=o/'runs'/a['ref'];mf=read(b/'manifest.json');d=b/'evidence'
assert mf['tester_sha256']==sha(w/'src/tests/native_active_uninstall.py') if 'tester_sha256'in mf else mf['test_rc']==1
wire=d/'uninstall-wire.jsonl'
original=[json.loads(s)for s in wire.read_bytes().splitlines()]
rx=original[-1]
assert rx['label']=='emergency-off'and rx['before']['counters']==rx['after']['counters']==[]
assert 'removes plugin-owned persistent and live rules' in log(d,'test')
failed=[r for r in rx['flows'] if not r['received']]
assert len(rx['flows'])==8 and len(failed)==2 and {r['flow']for r in failed}=={'4-tcp','6-tcp'}
rows=[]
for row in failed:
 assert row['kind']=='existing'and row['error']=='deadline'
 t0=row['tcp_before'];t1=row['tcp_after']
 assert t0['unacked']>0 and t0['backoff']>0 and t1['unacked']==t1['backoff']==0 and t1['state']==1
 assert t1['total_retrans']>t0['total_retrans']
 duration=row['finish']-row['start'];assert duration>2.
 prior=b'a'*32;current=b'b'*32
 for pause in (0.,duration):
  now=0.
  read_sock,write_sock=socket.socketpair()
  with read_sock,write_sock:
   write_sock.sendall(prior+current)
   class Reader:
    type=socket.SOCK_STREAM
    def settimeout(self,t):read_sock.settimeout(t)
    def recv(self,n):
     global now
     v=read_sock.recv(n);now=pause
     return v
   got,buf,skipped,err=module['receive'](Reader(),current,b'')
   assert got==(pause==0)and not buf and skipped==1
   if not got:assert err=='deadline' and read_sock.recv(32)==current
   rows.append(dict(flow=row['flow'],observed_duration=round(duration,4),previous_unacked=t0['unacked'],ending_unacked=t1['unacked'],unacked_is_not_receipt_evidence=True,prior_backoff=t0['backoff'],ending_backoff=t1['backoff'],retransmit_increment=t1['total_retrans']-t0['total_retrans'],simulation_elapsed_s=round(pause,4),simulated_result=got,current_buffered_after_deadline=not got,driver_sha256=sha(test),wire_sha256=sha(wire),first_manifest_sha256=sha(b/'manifest.json')))
table('emergency-off-timing',rows)
notes=dict(attempt=a['ref'],test_limit_s=2,initial_fresh_echo_or_existing_udp=6,existing_tcp_late=2,source_sha256=sha(test),control_trials=4,scope='The actual receiver was run with queued replies and a controlled clock on a local socket pair. A delayed read of the previous reply can produce a deadline with the next reply still queued. This does not prove which bytes reached the original sockets or change the failed result.')
reruns=[]
for p in o.glob('campaigns/*/progress.json'):
 for v in read(p):
  if v.get('source_job')!='life/027'or v['state']!='passed':continue
  assert v['args']==a['args']and v['driver']==a['driver']and v.get('env',{})==a.get('env',{}) and v['start']>a['end']
  q=o/'runs'/v['ref'];r=read(q/'manifest.json');f=q/'evidence/uninstall-wire.jsonl'
  assert r['ok']and r['powered_off']and r['stopped']and not r['test_rc'] and not r['status']
  events=[json.loads(s)for s in f.read_bytes().splitlines()]
  for name in ('emergency-off','after-uninstall'):
   relevant=[s for s in events if s['label']==name or s['label'].startswith(name+'-retry-')]
   assert relevant
   for flow in ('4-tcp','6-tcp','4-udp','6-udp'):
    for kind in ('existing','new'):
     records=[t for z in relevant for t in z['flows']if t['kind']==kind and t['flow']==flow]
     assert records and any(t['received']for t in records)
     if kind=='existing':assert all(t['source']==records[0]['source'] for t in records)
  reruns.append(dict(run=v['ref'],exact=True,wire_sha256=sha(f),manifest_sha256=sha(q/'manifest.json')))
notes.update(repeats=reruns)
if not os.getenv('INTERIM'):assert reruns
save('emergency-off-review',notes)
print('controlled delay',len(rows),'cases. Verified fresh attempts',len(reruns))
