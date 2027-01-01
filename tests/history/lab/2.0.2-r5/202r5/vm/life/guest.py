if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import subprocess as sp,os,sys,json,hashlib,shutil,time,re
from pathlib import Path as P
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
stage=P('/mnt/pg-test');out=P('/mnt/pg-evidence');assert stage.is_mount() and out.is_mount()
name='luci-app-proxy-guard'
apk=bool(shutil.which('apk'));typ='apk' if apk else 'ipk'
manifests=json.loads((stage/'files.json').read_text())
conf=P('/etc/config/proxy_guard')
mod=P('/usr/lib/lua/proxy_guard_native.so')
def cmd(*a,check=True,timeout=220):
 r=sp.run([str(e) for e in a],text=True,capture_output=True,timeout=timeout)
 if r.returncode and check:raise RuntimeError((a,r.returncode,r.stdout[-400:],r.stderr[-550:]))
 return r
def run(*a):return cmd(*a).stdout.strip()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def good(ok,k):
 if not ok:raise AssertionError(k)
 print('PASS',k,flush=True)
def state():
 for i in range(32):
  v=cmd('ubus','-S','-t','7','call','proxy_guard','status',check=False)
  if v.returncode==0 and v.stdout.strip():return json.loads(v.stdout)
  time.sleep(1)
 raise AssertionError('RPC failed')
def pkg():
 return run('apk','--no-network','list','--installed',name) if apk else run('opkg','status',name)
def install(folder):
 media=stage/folder
 target=next(media.glob('*.'+typ))
 if apk:
  keys=P('/tmp/life-keys');keys.mkdir(mode=0o700,exist_ok=True)
  shutil.copy2(media/'proxy-guard-local.pem',keys/'proxy-guard-local.pem')
  print(run('apk','--keys-dir',keys,'--no-network','verify',target))
  args=['apk','--no-network','--repositories-file','/dev/null','--keys-dir',keys]
  args+=['add',target]
 else:
  args=['opkg','install',target]
 print('install',folder,sha(target))
 r=cmd(*args,check=False)
 print(r.returncode,r.stdout[-520:],r.stderr[-500:])
 good(r.returncode==0,'package transaction ok')
 return r.returncode
def snapshot():
 return {p.name:sha(p) for p in map(P,['/etc/config/network','/etc/config/dhcp','/etc/config/firewall']) if p.is_file()}
def verify(k,enabled=False):
 m=manifests[k]; version,rev='2.0.2',int(m['pkg'].split('-')[-1].lstrip('r'))
 good(m['pkg'] in pkg(),'package version '+m['pkg'])
 st=state();print('state', {j:st.get(j) for j in ('version','package_release','phase','enabled','enforcement','firewall_present')})
 good(st['version']==version and st['package_release']==rev and st['enabled']==enabled,'RPC version, release, enabled')
 good(st['enforcement']=='off' and not st['firewall_present'],'no guarding in monitor or disabled mode')
 good(run('/usr/libexec/proxy-guard-core','check')==version,'native core version')
 good(run('lua','-e',"local n=require'proxy_guard_native';assert(type(n.https_batch)=='function'); print(n.version)")==version,'Lua native version and HTTPS')
 good(run('ucode','-e','let n=require("proxy_guard_observe");print(n.version)')==version,'ucode observer version')
 display=version+' (r'+str(rev)+')'
 good(display in P('/www/luci-static/resources/view/proxy-guard/overview.js').read_text(),'overview version '+display)
 good(conf.stat().st_mode&0o777==0o600,'configuration mode')
 mismatched=[f for f,h in m['files'].items() if (f!='etc/config/proxy_guard' or not enabled) and (not P('/'+f).is_file() or sha(P('/'+f))!=h)]
 good(not mismatched,'installed file hashes except customized configuration when enabled, mismatches '+str(mismatched))
 good(all(P('/etc/rc.d/'+i).is_symlink() for i in ['S18proxy-guard','K10proxy-guard','S17proxy-guard-setup','K09proxy-guard-setup']),'service startup links')
 print('module',sha(mod))
 if enabled:
  for _ in range(30):
   if not cmd('/etc/init.d/proxy-guard','running',check=False).returncode:break
   time.sleep(1)
  else:raise AssertionError('service did not resume')
  good(run('uci','get','proxy_guard.main.mode')=='monitor','resumed monitor mode')
 return {'native':sha(mod),'rpc':st['version'],'release':st['package_release'],'module':version,'enabled':st['enabled'],'package':m['pkg'],'package_sha256':m['sha256'],'files':len(m['files'])}
def config_state():
 return dict(sha=sha(conf),confirmed=sha(P('/etc/proxy-guard/setup/confirmed')),export=hashlib.sha256(run('uci','export','proxy_guard').encode()).hexdigest(),opts={k:run('uci','get','proxy_guard.main.'+k) for k in ('enabled','mode','socks_port','public_hb_timeout')})
assert all(not run('ip',fam,'route','show','default') for fam in ('-4','-6'))
snapshot0=snapshot()
prior=(stage/'oldver').read_text().strip()
install('old')
good(('Version: '+prior) in pkg(),'installed previous '+prior)
good(run('uci','get','proxy_guard.main.enabled')=='0','default off')
run('uci','set','proxy_guard.main.socks_port=11379')
run('uci','set','proxy_guard.main.public_hb_timeout=4')
run('uci','commit','proxy_guard')
before=sha(conf)
print('before',before)
ui=P('/www/luci-static/resources/view/proxy-guard/overview.js')
old_ui=ui.read_text()
phrases=['Check details are listed below.', 'By default, checks use the official heartbeat service']
good(all(k in old_ui for k in phrases),'both original notices present on r4')
install('new')
good(run('uci','get','proxy_guard.main.socks_port')=='11379' and run('uci','get','proxy_guard.main.public_hb_timeout')=='4','preserved two customized settings')
print('after',sha(conf))
good(sha(conf)==before,'config file preserved')
manifests['new']['files']['etc/config/proxy_guard']=before
result=verify('new')
new_ui=ui.read_text()
good(not any(k in new_ui for k in phrases+['_official_notice','pg-heartbeat-notice']),'both requested notices removed')
good(all(k in new_ui for k in ('pg-check-details','pg-recovery-history','_third_party_notice','Risk warning and disclaimer','this.logWarning, this.logBox')),'check details, history, third-party notice and event log retained')
result.update(oldver=prior,preserved=before)
good(snapshot()==snapshot0,'network/firewall/DHCP unchanged')
(out/'install.json').write_text(json.dumps(result,indent=2)+'\n')
