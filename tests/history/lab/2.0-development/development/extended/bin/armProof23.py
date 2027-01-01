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



tag=o.name
def machine(d,arm=False):
 row=read(d/'manifest.json')
 assert row['ok'] and row['stopped']and row['powered_off']and not row['status']and not row.get('error'),d
 if arm:
  assert row['accel']=='tcg'and row['command'][row['command'].index('-nic')+1]=='none'
 else:assert row['kvm']['enabled']
 return row
vms={};arm=[]
for ver in ('24','25'):
 r,=(o/'setup').glob('ow'+ver+'-probe-*')
 machine(r)
 vms['ow'+ver]=dict(distribution=re.search(r"^DISTRIB_DESCRIPTION='(.*)'",(r/'identity.txt').read_text(),re.M)[1])
for arch in ['aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76']:
 for ver in ('24','25'):
  family='g' if arch.endswith('generic') else arch.rsplit('-',1)[-1]
  roots=sorted((o/'arm').glob('arm'+ver+'-full'+tag+family+'-*'))
  if os.getenv('INTERIM')and (len(roots)<2 or not read(roots[-1]/'manifest.json').get('stopped')):continue
  assert len(roots)==2,roots
  first,second=roots
  a,b=machine(first,True),machine(second,True)
  s=(first/'install.log').read_text()
  assert 'PASS ARM native timed permit '+arch in s and 'PASS disabled' in s and 'PASS Observe' in s
  assert '2.0.0' in (second/'boot.log').read_text() and (second/'uninstall.log').stat().st_size
  assert a['sha256']==b['sha256'] and a['cpu']==b['cpu'] and 'armsr/armv8'in(first/'identity.log').read_text()
  k,=release.glob('*_'+arch+('.ipk'if ver=='24'else'.apk'))
  arm.append(dict(architecture=arch,firmware=vms['ow'+ver]['distribution'],system='armsr/armv8',virtualization='QEMU TCG',cpu=a['cpu'],package_manager='opkg'if ver=='24'else'apk',extra_arch_in_guest=family!='g',installed=True,rpc_status='off',kernel_permits=True,rebooted=True,uninstalled=True,installer_run=first.name,reboot_run=second.name,media_sha256=a['sha256'],package_sha256=sha(k),install_sha256=sha(first/'install.log'),uninstall_sha256=sha(second/'uninstall.log')))
if arm:table('arm',arm)
print('ARM boot packages',len(arm))
if not os.getenv('INTERIM'):assert len(arm)==8
