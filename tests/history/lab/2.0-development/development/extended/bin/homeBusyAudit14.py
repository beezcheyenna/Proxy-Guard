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
trials=[]
for f in sorted((o/'home24-recovery').glob('is24-busy-*/manifest.json')):
 d=f.parent;e=d/'evidence'
 m=read(f);mode=m['mode']
 if os.getenv('INTERIM') and not m.get('stopped'):continue
 assert m['id']==d.name and m['observer_sha256']==sha(w/'bin/homeBusyGuest14.py')
 assert m['ok'] and m['status']==0 and m['powered_off'] and m['stopped'] and m['kvm']['enabled'] and not m.get('error')
 assert mode in ['web','public'] and m['test']=='client_guard' and m['combo']=='hpt' and m['test_rc']==0 and m['trace-setup_rc']==0
 assert 'luci-app-homeproxy - 1790927939~fadaa67' in log(e,'client-install')
 exit=read(e/'exit-observed.json');blk=read(e/'blocked-observed.json');fin=read(e/'recovery-observed.json')
 assert all(blk[k]==v for k,v in exit.items()) and all(fin[k]==v for k,v in blk.items())
 assert fin['mode']==mode and fin['command_status']==fin['tun_status']==1 and fin['busy'] and fin['held_during_exit'] and fin['tun_present_on_exit']
 assert fin['enforcement']=='blocked' and fin['stale_tun_while_blocked'] and fin['final_state']=='allowing' and fin['new_client_active'] and fin['stable_after_restart']=='normal'
 t=read(e/'observed-identity.json')
 assert t['guard']==sha(w/'src/tests/native_client_guard.py') and t['client']==sha(w/'opt/hp-inspect/etc/init.d/homeproxy')
 assert t['ip']==read(o/'results/homeproxy-natural-summary.json')['ip_sha256']
 row,=(e/'stop-observed.tsv').read_text().splitlines();pid,uptime,which,status,attached=row.split()
 assert which==mode and int(status)==1 and int(attached)==1 and (e/('ip-stop-'+pid+'.err')).read_text().strip()=='ioctl(TUNSETIFF): Resource busy'
 p=e/'pg-integration-result.json';v=read(p)
 assert v['ok'] and v['case']=='hpt' and len(v['checks'])>=33
 assert all(k in ' '.join(v['checks']) for k in ('native client stop revokes access','native client stop blocks new TCP/UDP IPv4/IPv6 flows','native client restart restores TCP/UDP IPv4/IPv6 forwarding','native client restart completes stable observation'))
 assert 'EXPECTED CLIENT STOP BUSY' in log(e,'test') and 'PASS COMPLETE_REAL_CLIENT_INTEGRATION hpt' in log(e,'test')
 trials.append(dict(run=d.name,fw='is24',**fin,checks=len(v['checks']),controlled=True,manifest_sha256=sha(f),evidence_sha256=sha(p),recovery_sha256=sha(e/'recovery-observed.json')))
print('verified deliberate HomeProxy exit 1 and normal recovery',[(r['mode'],r['block_observed_elapsed'],r['checks'])for r in trials])
if os.getenv('INTERIM'):sys.exit(0)
assert len(trials)==2 and {r['mode']for r in trials}=={'public','web'}
table('homeproxy-busy-recovery',trials)
