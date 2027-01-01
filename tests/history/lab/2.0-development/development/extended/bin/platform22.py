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



def machine(d):
 m=read(d/'manifest.json')
 assert m['id']==d.name and m['ok']and m['powered_off'] and m['stopped']and not m['status']and m['kvm']['enabled']and not any(m.get(k)for k in ('capture_error','export_error','end_error','error')),d.name
 return m
rows=[];units=[]
for fw in ['ow24','ow25','im24','im25','is24','is25']:
 d,=(o/'setup').glob(fw+'-guard-*')
 m=machine(d);z,=(o/'setup').glob(fw+'-probe-*')
 n=machine(z)
 package,=release.glob('*_x86_64.'+('ipk'if fw.endswith('24')else 'apk'))
 assert package.name+': OK'in log(d,'guard')and 'proxy-guard-local.pem: OK'in log(d,'guard')
 state=json.loads((z/'status.json').read_text().removeprefix('proxy_guard\n'))
 assert state['version']=='2.0.0'and state['enforcement']=='off'and not state['enabled']and 'nft OK'in log(z,'probe')
 dist=re.search(r"^DISTRIB_DESCRIPTION='(.*)'",(z/'identity.txt').read_text(),re.M)[1]
 assert n['base']==m['prepared']
 rows.append(dict(firmware=fw,system=dist,architecture='x86_64',format=package.suffix[1:],version=state['version'],backend='KVM',install=d.name,cold_probe=z.name,initial_enforcement=state['enforcement'],package_sha256=sha(package),install_sha256=sha(d/'guard.log'),status_sha256=sha(z/'status.json'),prepared_disk_sha256=m['sha256']))
 if not fw.startswith('ow'):continue
 b,=(o/'runs').glob(fw+'-components-*');mc=machine(b)
 for k in ['auxiliary','units','more-ucode','lock']:
  f=log(b,k);lines=f.splitlines()
  ok=[l for l in lines if l.startswith('PASS')]
  assert ok and not any(l.startswith(('FAIL','Traceback','AssertionError:'))for l in lines)
  if k=='units':
   assert 'PASS 33 heartbeat and API policy assertions'in f and 'PASS 451 fast state assertions'in f
  units.append(dict(firmware=fw,suite=k,pass_messages=len(ok),run=b.name,sha256=sha(b/(k+'.log'))))
table('firmware-installations',rows)
table('component-results',units)
print('fresh installations',len(rows),'components',sum(r['pass_messages']for r in units))
