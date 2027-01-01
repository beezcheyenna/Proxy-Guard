if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re,hashlib,json,sys
def digest(p):
 return hashlib.sha256(P(p).read_bytes()).hexdigest()
def j(p):return json.loads(P(p).read_text())
checks=j('../checks/r10.json')
assert digest('../candidate/SHA256SUMS')==checks['sha']=='2632ceee1f7f7bdc4d339e969b7dd6379bbb9ca9355e6b724839ca456add7a6c'
assert digest('../old/SHA256SUMS')=='f717d034ac2ff3aef591e962ec6727f35b249ba35a01f453c34a469bdc9a7d82'
old={f:h for h,f in (x.split() for x in P('../old/SHA256SUMS').read_text().splitlines())}
refs=j('reference.json')
records=[]
for path in sorted(P('upgrades').glob('*/case.json')):
 m=j(path);d=path.parent/m['fw'];r=m[m['fw']]
 if m['result']!='executed':
  if not (d/'recheck/recheck.json').exists():
   print(path,m['result'],r.get('error',''));continue
  assert r['error']=='timeout on serial' and r['reboot'] and r['config_preserved']
  q=j(d/'recheck/recheck.json')
  assert q['prior_slot']==r['slot'] and q['prior_pid']==r['pid']
  assert q['base_after']==r['base_before'] and q['exit']==0 and q['removed']
  assert q['runner']==digest('recheck.py')
  assert not q.get('stop_note') and all(json.loads(l)[3]==0 for l in (d/'recheck/steps.jsonl').read_text().splitlines())
  assert 'luci-app-proxy-guard' not in (d/'recheck/packages.log').read_text()
  assert (d/'recheck/removed.log').read_text().strip().endswith('removed')
  assert (d/'recheck/files.log').read_text().strip().endswith('clean')
  assert (d/'recheck/cold-id.txt').read_text()!=(d/'reboot-id.txt').read_text()
  assert q['command'][q['command'].index('-nic')+1]=='none' and '-netdev' not in q['command']
 read=lambda n:(d/n).read_text()
 ver=r['version'];typ='ipk' if ver=='24' else 'apk'
 prior=next(P('../old').glob('*_aarch64_generic.'+typ))
 now=P('../candidate')/r['package']
 assert old[prior.name]==digest(prior)==r['old_sha']
 assert digest(now)==r['sha256']==checks['items'][now.name]
 for f in (prior,now):assert f.name+': OK' in read('identity.log')
 if typ=='apk':
  assert prior.name+': OK' in read('r8-install.log')
  assert now.name+': OK' in read('install.log')
  assert old['proxy-guard-local.pem']==r['kit']['prior-keys/proxy-guard-local.pem']
  assert checks['items']['proxy-guard-local.pem']==r['kit']['candidate-keys/proxy-guard-local.pem']
 assert re.search(r'2\.0\.0-r?8\b',read('r8-version.log'))
 assert re.search(r'2\.0\.0-r?10\b',read('verify.txt'))
 assert r['sha256'] in read('verify.txt')
 assert read('r8.uci')==read('upgraded.uci')==read('after.uci')==read('reboot.uci')
 for key,value in (('socks_port','15671'),('log_kib','72'),('public_hb_timeout','4')):
  assert "option "+key+" '"+value+"'" in read('r8.uci')
 for n in ['r8-rpc.json','state.json','restarted.json','reboot-rpc.json']:
  rpc=j(d/n)
  assert rpc['package_release']==(8 if n.startswith('r8-') else 10)
  assert rpc['enabled']==False and rpc['phase']=='disabled' and rpc['enforcement']=='off' and rpc['firewall_present']==False
 assert read('reboot-id.txt').strip()!=read('end.log').strip().splitlines()[-1]
 assert read('reboot-id.txt').strip()!=read('isolation.log').strip().splitlines()[-1]
 assert read('reboot-files.txt')==read('after-files.txt')
 assert {k.lstrip('/'):h for h,k in (l.split()for l in read('after-files.txt').splitlines())}==refs['UI']|refs[typ+'-aarch64_generic']
 assert refs[typ+'-aarch64_generic']['usr/lib/lua/proxy_guard_native.so'] not in read('r8-custom.log')
 assert read('private-probe.log').split()==['7','0','0','3','0','0']
 assert any(json.loads(l)[0]=='remove.log' and json.loads(l)[3]==0 for l in read('steps.jsonl').splitlines())
 assert r['config_preserved'] and r['reboot']
 assert r['base_before']==r['base_after']==digest(r['base'])
 assert r['exit']==0 and not (P('../staging')/r['slot']).exists()
 assert r['command'][r['command'].index('-nic')+1]=='none' and '-netdev' not in r['command']
 assert r.get('stop_note')=='timeout on serial' and all(json.loads(l)[3]==0 for l in read('steps.jsonl').splitlines())
 assert r['engine']==digest('engine.py') and r['guard']==digest('vmguard.py') and m['runner']==digest('upgrade.py')
 assert r['preflight']=={'0':False,'1':True,'65535':True,'65536':False}
 res=dict(directory=str(d),firmware=ver,format=typ,before=read('r8-version.log').strip(),after=read('verify.txt').splitlines()[0],before_hash=digest(prior),after_hash=digest(now),uci_export=digest(d/'r8.uci'),uci_bytes_preserved=r['byte_equal'],reboot=r['reboot'],initial_run=m['result'],initial_reason=r.get('error'),removed=q['removed'],cold_boot_id=(d/'recheck/cold-id.txt').read_text().strip())
 records.append(res)
 print(d,'PASS',r['byte_equal'])
if '--save' in sys.argv:
 assert {x['format'] for x in records}=={'ipk','apk'}
 P('upgrades.json').write_text(json.dumps(records,indent=2)+'\n')
