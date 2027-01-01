if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,json,re,sys
def sha(p):return hashlib.sha256(P(p).read_bytes()).hexdigest()
def jj(p):return json.loads(P(p).read_text())
assert sha('../old/SHA256SUMS')=='f717d034ac2ff3aef591e962ec6727f35b249ba35a01f453c34a469bdc9a7d82'
assert sha('../candidate/SHA256SUMS')=='2632ceee1f7f7bdc4d339e969b7dd6379bbb9ca9355e6b724839ca456add7a6c'
source={k:{name:h for h,name in (t.split()for t in P('..',k,'SHA256SUMS').read_text().splitlines())}for k in ('old','candidate')}
rows=[]
ref=jj('reference.json')
for f in sorted(P('target-upgrades').glob('*/case.json')):
 item=jj(f)
 if item['result']!='executed':print(f,item['result']);continue
 d=f.parent/item['fw'];r=item[item['fw']]
 ver=r['version'];chip=r['chip'];arch='aarch64_cortex-'+chip
 fmt='ipk' if ver=='24' else 'apk'
 assert chip in ('a53','a72','a76')
 assert r['command'][r['command'].index('-cpu')+1]=='cortex-'+chip
 assert r['command'][r['command'].index('-nic')+1]=='none' and '-netdev' not in r['command']
 assert r['base_before']==r['base_after']==sha(r['base']) and r['exit']==0 and not r.get('stop_note')
 assert r['engine']==sha('engine.py') and r['guard']==sha('vmguard.py') and item['runner']==sha('delta.py')
 assert r['reference']==sha('reference.json') and r['manifest']==sha('../candidate/SHA256SUMS')
 assert not (P('../staging')/r['slot']).exists() and r['kernel']==sha(r['kernel_file'])
 text=lambda n:(d/n).read_text()
 assert all(json.loads(s)[3]==0 for s in text('steps.jsonl').splitlines())
 for group,file,label,key in [('old','r8-install.log',8,'prior-keys'),('candidate','install.log',10,'candidate-keys')]:
  pkg=next(P('..',group).glob('*_'+arch+'.'+fmt))
  assert source[group][pkg.name]==sha(pkg)==r['old_sha' if label==8 else 'sha256']
  assert pkg.name+': OK' in text('identity.log')
  if fmt=='apk':
   assert pkg.name+': OK' in text(file)
   assert source[group]['proxy-guard-local.pem']==r['kit'][key+'/proxy-guard-local.pem']
  assert re.search(r'2\.0\.0-r?'+str(label)+r'\b',text('r8-version.log' if label==8 else 'verify.txt'))
  rpc=jj(d/('r8-rpc.json' if label==8 else 'state.json'))
  assert rpc['version']=='2.0.0' and rpc['package_release']==label and rpc['enabled']==False
  assert rpc['phase']=='disabled' and rpc['enforcement']=='off' and rpc['firewall_present']==False
 assert text('r8.uci')==text('upgraded.uci')==text('before.uci')==text('after.uci') and r['config_preserved']
 for k,v in [('socks_port','15671'),('public_hb_timeout','4'),('log_kib','72')]:assert f"option {k} '{v}'" in text('after.uci')
 assert text('r8.sha256')==text('upgraded.sha256') and r['byte_equal']
 assert 'upgrad' in text('install.log').lower()
 assert r['preflight']=={'0':False,'1':True,'65535':True,'65536':False}
 assert text('private-probe.log').split()==['7','0','0','3','0','0']
 native=ref[fmt+'-'+arch]
 assert native['usr/lib/lua/proxy_guard_native.so'] not in text('r8-custom.log')
 assert {p.lstrip('/'):h for h,p in (l.split() for l in text('after-files.txt').splitlines())}==native|ref['UI']
 rows.append(dict(directory=str(d),arch=arch,firmware=ver,format=fmt,old=r['old_sha'],new=r['sha256'],uci_sha=text('upgraded.sha256').strip().split()[0],old_native=text('r8-custom.log').strip().splitlines()[-1].split()[0],new_native=native['usr/lib/lua/proxy_guard_native.so']))
 print(d,'PASS')
if '--save'in sys.argv:
 assert len(set((x['arch'],x['firmware'])for x in rows))==6
 P('target-upgrades.json').write_text(json.dumps(rows,indent=2)+'\n')
