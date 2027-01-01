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


def lines(f):return [json.loads(l) for l in f.read_bytes().splitlines() if l]
score={};rows=[];skips=[];starts={}
for p in sorted((o/'home24-flows').glob('*/manifest.json')):
 m=read(p)
 if not m.get('stopped') and os.getenv('INTERIM'):continue
 fw=m['fw'];d=p.parent;e=d/'evidence'
 assert m['stopped']and m['powered_off']and m['status']==0 and m['kvm']['enabled'] and m['test']=='tundiag'
 assert m['controller_sha256']==sha(w/'bin/home24Flows.py') and m['trace_rc']in (0,1)and (m['trace_rc']==0)==m['ok']
 assert P(m['base'])==w/('vm/v14/prepared/'+fw+'-guard.qcow2')and m['combo']=='hpt'
 assert re.search('luci-app-homeproxy( - |-){1}1790927939~fadaa67',log(e,'client-install'))
 f=read(e/'files.json')
 assert f['home']==sha(e/'homeproxy')=='47e624476a7a409209496de47cd64f73fed7dc86698cf6d6ec2b286c25c88340'
 assert f['rc']==sha(e/'rc.common')and f['ip_exec']==f['ip']
 rc=(e/'rc.common').read_text()
 assert rc.strip().endswith('$action "$@"') and re.search(r'stop\(\) \{\s+procd_lock\s+stop_service "\$@"\s+procd_kill [^\n]+\n\s+if eval "type service_stopped".*\n\s+service_stopped\s+fi\s+\}',rc)
 assert re.search(r'service_stopped\(\).*?ip tuntap del mode tun name "\$tun_name" 2>"/dev/null"\s+\}',(e/'homeproxy').read_text(),re.S)
 assert read(e/'traffic.json')['sha256']==sha(w/'src/tests/native_client_guard.py')
 before=lines(e/'returned.jsonl');after=lines(e/'control.jsonl')
 if not m['ok']:
  detail=log(e,'trace')
  assert 'in echo'in detail and 'line 89, in <module>'in detail
  if 'line 60, in echo'in detail:
   assert detail.rstrip().endswith('AssertionError') and 'assert select.select([p.stdout],[],[],12)[0]'in (w/'bin/home24Flows.py').read_text().splitlines()[59]
   failed='echo readiness timeout before stop'
  else:
   assert 'line 62, in echo'in detail and detail.strip().splitlines()[-1].startswith('AssertionError: {') and 'False'in detail.strip().splitlines()[-1]
   failed='echo response incomplete before stop'
  assert len(before)==len(after)<24
  assert all(a['proxy_guard']=='stopped' and b['restarted']and b['rechecked_down']and a['index']==b['index'] for a,b in zip(before,after))
  skips.append(dict(firmware=fw,run=m['id'],end=m['end'],attempted_cycles=len(after),failed_step=failed,manifest_sha256=sha(p),trace_sha256=sha(e/'trace.log')))
  continue
 starts[fw]=m['start']
 assert len(before)==len(after)==24
 for i,(a,b) in enumerate(zip(before,after)):
  assert a['index']==i and a['observed']and a['proxy_guard']=='stopped'
  assert a['open_connections']==(1,4,8)[i%3]*4 and a['echoes']==a['open_connections']*2
  assert all(b[k]==val for k,val in a.items())
  assert b['restarted']and b['rechecked_down'] and 0<=a['seconds']<75
  assert b['stop_exit']in (0,1) and (b['stop_exit']!=0 or not b['cleanup_after_stop'])
  assert b['tun_exit']==b['stop_exit']and b['reason']in ('none','busy')
  if b['reason']=='busy':assert b['tun_exit']==1 and 'busy'in log(e,'tun-'+str(i)).lower()
  else:assert b['tun_exit']==0
  rows.append(dict(firmware=fw,run=m['id'],manifest_sha256=sha(p),evidence_sha256=sha(e/'control.jsonl'),**b))
 assert fw not in score
 score[fw]=dict(tests=len(after),stops_returning_busy=sum(v['tun_exit']==1 for v in after),proxy_guard_processes=0,restarted=sum(v['restarted']for v in after),echoes=sum(v['echoes']for v in after))
if rows:table('homeproxy-flow-control',rows)
print('verified full controls',list(score),'prior interruptions',len(skips))
if skips:table('homeproxy-control-interruptions',skips)
if not os.getenv('INTERIM'):
 assert set(score)=={'ow24','im24','is25','ow25','is24','im25'}and len(rows)==144
 assert all(starts[k['firmware']]>k['end']for k in skips)
 save('homeproxy-flow-control-summary',dict(per_firmware=score,initial_interrupted_attempts=len(skips),tests=len(rows),stops_returning_busy=sum(r['tun_exit']==1 for r in rows),all_restarted=all(r['restarted']for r in rows),scope='HomeProxy with live test connections while Proxy Guard is stopped. If stop returns busy, the recorded return value comes from the TUN removal. A separate cleanup is used where necessary before each independent restart.'))
