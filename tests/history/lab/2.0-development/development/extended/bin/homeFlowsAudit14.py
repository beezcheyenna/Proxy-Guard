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
def verify_stopped(d):
 m=read(d/'manifest.json')
 assert m['ok'] and m['stopped']and m['powered_off'] and m['status']==0 and m['kvm']['enabled'] and m['test']=='tundiag'
 assert m['controller_sha256']==sha(w/'bin/home24Flows.py') and m['trace_rc']==0
 assert P(m['base'])==w/'vm/v14/prepared/is24-guard.qcow2' and m['combo']=='hpt'
 return m
def lines(f):return [json.loads(x)for x in f.read_text().splitlines()]
d,=[p.parent for p in (o/'home24-flows').glob('is24-tundiag-*/manifest.json')]
m=verify_stopped(d)
e=d/'evidence'
assert 'luci-app-homeproxy - 1790927939~fadaa67' in log(e,'client-install')
f=read(e/'files.json')
assert f['home']==sha(e/'homeproxy')=='47e624476a7a409209496de47cd64f73fed7dc86698cf6d6ec2b286c25c88340'
assert f['rc']==sha(e/'rc.common') and f['ip_exec']==f['ip']
rc=(e/'rc.common').read_text()
assert rc.strip().endswith('$action "$@"') and re.search(r'stop\(\) \{\s+procd_lock\s+stop_service "\$@"\s+procd_kill [^\n]+\n\s+if eval "type service_stopped".*\n\s+service_stopped\s+fi\s+\}',rc)
assert re.search(r'service_stopped\(\).*?ip tuntap del mode tun name "\$tun_name" 2>"/dev/null"\s+\}',(e/'homeproxy').read_text(),re.S)
assert read(e/'traffic.json')['sha256']==sha(w/'src/tests/native_client_guard.py')
before=lines(e/'returned.jsonl')
after=lines(e/'control.jsonl')
assert len(before)==len(after)==24
rows=[]
for i,(a,b)in enumerate(zip(before,after)):
 assert a['index']==i and a['observed'] and a['proxy_guard']=='stopped'
 assert a['open_connections']==(1,4,8)[i%3]*4 and a['echoes']==a['open_connections']*2
 assert all(b[k]==val for k,val in a.items())
 assert b['restarted'] and b['rechecked_down'] and 0<=a['seconds']<75
 assert b['stop_exit']in (0,1) and (b['stop_exit']!=0 or not b['cleanup_after_stop'])
 if b['observed']:
  assert b['tun_exit']==b['stop_exit'] and b['reason'] in ('none','busy')
  if b['reason']=='busy':
   assert b['tun_exit']==1 and 'busy' in log(e,'tun-'+str(i)).lower()
  else:assert b['tun_exit']==0
 else:
  assert b['tun_exit']==None and b['reason']=='unobserved'
 rows.append(dict(run=m['id'],firmware='is24',**b))
table('homeproxy-flow-control',rows)
res=dict(run=m['id'],proxy_guard_enabled=False,proxy_guard_processes=0,connections=sum(r['open_connections']for r in rows),echoes=sum(r['echoes'] for r in rows),cycles=len(rows),restart_ok=sum(r['restarted']for r in rows),untouched_stops=sum(not r['observed'] for r in rows),untouched_exit_one=sum(not r['observed']and r['stop_exit']==1 for r in rows),tracked_stops=sum(r['observed']for r in rows),tracked_exit_one=sum(r['observed']and r['stop_exit']==1 for r in rows),tracked_tun_busy=sum(r['reason']=='busy' for r in rows),manifest_sha256=sha(d/'manifest.json'),evidence_sha256=sha(e/'control.jsonl'),client_sha256=f['home'],rc_sha256=f['rc'],ip_sha256=f['ip_sha256'])
save('homeproxy-flow-control-summary',res)
print({k:v for k,v in res.items()if 'sha256' not in k})
