if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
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

import subprocess as sp
a=o/'hpt-diagnostic'
previous=P(os.environ['PRIOR'])/'artifacts/v13/hpt-diagnostic'
rc=previous/'rc.common';hp=previous/'homeproxy'
assert sha(rc)=='dd8ae95c78d10cccf78cb487874f163ace4c1ee14dace05fe28393b19ba639e4'
assert sha(hp)=='47e624476a7a409209496de47cd64f73fed7dc86698cf6d6ec2b286c25c88340'
assert rc.read_text().strip().endswith('$action "$@"') and 'USE_PROCD=1' in hp.read_text()
assert re.search(r'stop\(\) \{\s+procd_lock\s+stop_service "\$@"\s+procd_kill [^\n]+\n\s+if eval "type service_stopped".*\n\s+service_stopped\s+fi\s+\}',rc.read_text())
assert re.search(r'service_stopped\(\).*?ip tuntap del mode tun name "\$tun_name" 2>"/dev/null"\s+\}',hp.read_text(),re.S)

valid=[];pilot=[]
for path in sorted(a.glob('im24-tundiag-*/manifest.json')):
 m=read(path);d=path.parent/'evidence'
 assert m['stopped'] and m['powered_off']and m['kvm']['enabled'] and m['status']==0
 assert m['ok'] and P(m['base'])==w/'vm/v14/prepared/im24-guard.qcow2' and m['trace_rc']==0 and m['controller_sha256']==sha(w/'bin/hpt-guest17b.py')
 assert 'luci-app-homeproxy - 1790927939~fadaa67'in (d/'client-install.log').read_text()
 runs=[json.loads(x)for x in(d/'control.jsonl').read_text().splitlines()]
 assert len(runs)==6 and all(t['index']==i and t['restarted'] and t['stop_exit']==t['tun_exit'] and t['proxy_guard']=='disabled' for i,t in enumerate(runs))
 for t in runs:
  t.update(run=m['id'],evidence_sha256=sha(d/'control.jsonl'))
  if t['reason']=='busy':
   assert t['tun_exit']==1 and 'busy'in(d/('tun-'+str(t['index'])+'.log')).read_text().lower()
  if t['reason']=='none':assert t['tun_exit']==0
 valid.extend(runs)
assert not pilot and len(valid)==6
active=[t for t in valid if t['requested_pause']]
regular=[t for t in valid if not t['requested_pause']]
print('client stop exit',[(t['requested_pause'],t['held_at_return'],t['tun_exit'],t['reason'])for t in valid])
assert len(active)==2 and len(regular)==4
assert all(t['held_at_return'] and t['reason']=='busy' and t['stop_exit']==1 and t['cleanup_after_release'] for t in active)
assert all(t['reason']=='none' and t['stop_exit']==0 and not t['cleanup_after_release'] for t in regular)
assert all(t['reason'] in ('none','busy') for t in regular)
table('homeproxy-tun-controls',valid)
save('homeproxy-tun-review',dict(homeproxy_version='1790927939~fadaa67',disabled=True,active_controls=len(active),regular_controls=len(regular),earlier_init_script_sha256=sha(hp),earlier_rc_sha256=sha(rc),simulated_busy=True))
