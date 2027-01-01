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


rows=[]
based=sorted((o/'runs').glob('ow25-rpcphase-*/manifest.json'))
for p in based:
 r=read(p);e=p.parent/'evidence';mode=r['guard_installed'];i=r['replicate']
 if not r.get('powered_off') and os.getenv('INTERIM'):continue
 assert r['id']==p.parent.name and r['test']=='rpcphase23' and r['fw']=='ow25'
 assert r.get('kvm',{}).get('enabled')and r['stopped'] and r['powered_off']and not r.get('status')
 assert not any(r.get(n) for n in ['export_error','capture_error','end_error'])
 if mode:
  assert r['source_disk']=='ow25-guard.qcow2'and r['integrity_rc']==0 and 'runtime integrity' in log(e,'integrity')
 else:
  assert r['source_disk']=='ow25-deps.qcow2'and r['absent_rc']==0 and 'verified-no-guard'in log(e,'absent')
 assert 'luci-app-passwall' in log(e,'client-install')and 'xray-core' in log(e,'client-install')
 assert all(r[n+'_rc']==0 for n in ('client-deps','client-install'))
 available=r.get('available_rc')==0 and 'session'in log(e,'available')
 faults=r['rpcd_faults']
 times=r['timing']
 assert times['before']<times['dependencies']<times['installed']
 assert faults==len(re.findall(r'rpcd\[\d+\]: segfault',log(e,'system')))
 rows.append(dict(replicate=i,proxy_guard_installed=mode,client_install_s=round(times['installed']-times['dependencies'],3),rpcd_faults=faults,all_kernel_faults=r['kernel_faults'],session_available_after=available,clean_run=available and not r['kernel_faults']and r['ok'],run=r['id'],manifest_sha256=sha(p),kernel_log_sha256=sha(e/'system.log')))
if rows:table('rpcd-controls',rows)
def counts(on):
 a=[r for r in rows if r['proxy_guard_installed']==on]
 return dict(runs=len(a),clean=sum(r['clean_run']for r in a),rpcd_faults=sum(r['rpcd_faults']for r in a),available=sum(r['session_available_after']for r in a))
stats=dict(plain=counts(False),installed=counts(True))
print(stats)
if not os.getenv('INTERIM'):
 assert len(rows)>=10 and len(rows)%2==0
 assert sorted([(r['replicate'],r['proxy_guard_installed'])for r in rows])==list(itertools.product(range(1,1+len(rows)//2),[False,True]))
 assert all(r['session_available_after']for r in rows)
 faults=list(csv.DictReader((dest/'system-faults.csv').open(encoding='utf-8-sig')))
 a=next(x for x in faults if x['job']=='trojanPinned/001'and x['program']=='rpcd')
 assert a['controller']=='review' and a['nearest_step']=='client-install'
 stats.update(observed_stage=a['nearest_step'],initial_run=a['run'],scope='OpenWrt 25 isolated client package installation, same fixture with and without the guard. This test does not establish the cause of the reported rpcd exit.')
 save('rpcd-control-summary',stats)
