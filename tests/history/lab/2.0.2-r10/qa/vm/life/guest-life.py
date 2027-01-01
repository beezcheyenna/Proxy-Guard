if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import subprocess as sp,os,sys,json,hashlib,shutil,time,re
from pathlib import Path as P
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
stage=P('/mnt/pg-test');out=P('/mnt/pg-evidence');assert stage.is_mount() and out.is_mount()
scene,when=sys.argv[1:];name='luci-app-proxy-guard'
apk=bool(shutil.which('apk'));typ='apk' if apk else 'ipk'
manifest=json.loads((stage/'files.json').read_text())[name]['files']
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
def verify(enabled=False):
 ver='2.0.2-r10' if apk else '2.0.2-10'
 good(ver in pkg(),'registered '+ver)
 errors=[k for k,h in manifest.items() if k!='etc/config/proxy_guard' and (not P('/'+k).is_file() or sha(P('/'+k))!=h)]
 good(not errors,'payload hashes except conffile, mismatches '+repr(errors))
 good(conf.stat().st_mode&0o777==0o600,'config 0600')
 st=state();print('status', {k:st.get(k) for k in ('version','package_release','phase','enabled','enforcement','firewall_present')})
 good(st['package_release']==10 and st['version']=='2.0.2' and st['enabled']==enabled,'RPC release and enabled state')
 good(st['enforcement']=='off' and not st['firewall_present'],'no guard in disabled or monitor mode')
 good(cmd('/usr/libexec/proxy-guard-core','check').returncode==0,'core check')
 good(cmd('lua','-e',"local n=require 'proxy_guard_native';assert(type(n.https_batch)=='function')").returncode==0,'native HTTPS binding')
 good(all(P('/etc/rc.d/'+k).is_symlink() for k in ['S18proxy-guard','K10proxy-guard','S17proxy-guard-setup','K09proxy-guard-setup']),'all four startup links')
 if enabled:
  for i in range(35):
   if cmd('/etc/init.d/proxy-guard','running',check=False).returncode==0:break
   time.sleep(1)
  else:raise AssertionError('enabled service did not resume')
  good(run('uci','get','proxy_guard.main.mode')=='monitor','monitor restarted')
 print('native module',sha(mod))
def uninstall():
 print(run('apk','--no-network','--repositories-file','/dev/null','del',name) if apk else run('opkg','remove',name))
 for i in range(26):
  if cmd('ubus','list','proxy_guard',check=False).stdout.strip()=='':break
  time.sleep(1)
 good(not cmd('ubus','list','proxy_guard',check=False).stdout.strip(),'RPC removed')
 good(not mod.exists() and not P('/usr/libexec/proxy-guard-core').exists() and not P('/etc/init.d/proxy-guard').exists() and not list(P('/etc/rc.d').glob('*proxy-guard*')),'native, services and startup links removed')
 good(cmd('nft','list','table','inet','proxy_guard',check=False).returncode!=0,'no residual table')
 print('config after uninstall',conf.exists(),[x.name for x in P('/etc/config').glob('proxy_guard*')])
def main():
 for fam in ['-4','-6']:assert not run('ip',fam,'route','show','default')
 if scene=='fresh':
  verify()
  good(run('uci','export','proxy_guard')==(out/'fresh.uci').read_text().strip(),'config persisted across full reboot')
  uninstall();return
 elsewhere()
def sample_files(stop):
 paths=[conf,P('/etc/proxy-guard/setup/pending.json'),P('/etc/proxy-guard/setup/confirmed'),P('/etc/proxy-guard/setup/trial-previous'),P('/usr/lib/opkg/info/luci-app-proxy-guard.conffiles')]
 last=None
 while not stop.is_set():
  row={}
  for f in paths+list(conf.parent.glob('proxy_guard-*')):
   try:
    b=f.read_bytes()
    if f.name=='pending.json':
     j=json.loads(b);b=j.get('previous','').encode()
    row[f.name]=hashlib.sha256(b).hexdigest()[:13]
   except (OSError,ValueError):continue
  if last!=row:
   print('TRACE',round(time.monotonic(),3),row,flush=True)
   last=row
  stop.wait(.02)

def install(folder='',force=False):
 media=stage/folder
 target=next(media.glob('*.'+typ))
 if apk:
  keys=P('/tmp/life-keys');keys.mkdir(mode=0o700,exist_ok=True)
  shutil.copy2(media/'proxy-guard-local.pem',keys/'proxy-guard-local.pem')
  good(sha(keys/'proxy-guard-local.pem')==sha(media/'proxy-guard-local.pem'),'matching public key for this stage')
  print(run('apk','--keys-dir',keys,'--no-network','verify',target))
  args=['apk','--no-network','--repositories-file','/dev/null','--keys-dir',keys]
  if force:args+=['--force-reinstall']
  args+=['add',target]
 else:
  args=['opkg','-V3']+(['--force-reinstall'] if force else [])+['install',target]
 print('install',folder,sha(target),force)
 r=cmd(*args,check=False)
 (out/('opkg-'+(folder or 'new')+'.log')).write_text(r.stdout+r.stderr)
 print(r.returncode,r.stdout[-520:],r.stderr[-500:])
 if not folder and scene=='same' and not force:return r.returncode
 good(r.returncode==0,'package transaction ok')
def snapshot():
 return {p.name:sha(p) for p in map(P,['/etc/config/network','/etc/config/dhcp','/etc/config/firewall']) if p.is_file()}
def elsewhere():
 if scene=='pending':
  sys.path.insert(0,'/src/tests')
  import native_package_replacement as repl
  repl.package=next(stage.glob('*.'+typ)).name
  repl.pending_reinstall(when);return
 if scene=='install':
  install();verify();return
 saved=out/'original.json'
 if when=='before':
  prior=snapshot()
  install(scene)
  prior_version={'legacy':'1.0.2','previous':'2.0.1-r2' if apk else '2.0.1-2','r9':'2.0.0-r9' if apk else '2.0.0-9','same':'2.0.2-r10' if apk else '2.0.2-10'}[scene]
  good(prior_version in pkg(),'original version '+prior_version)
  good(not state()['enabled'],'disabled initially')
  previous=sha(mod) if mod.exists() else ''
  def ub(obj,method,**kw):
   return json.loads(run('ubus','-S','-t','30','call',obj,method,json.dumps(kw)) or '{}')
  sid=ub('session','login',username='root',password='')['ubus_rpc_session']
  vals=dict(enabled='1',mode='monitor',check_mode='public',socks_port='11171',passwall_watch='0',setup_complete='1',public_hb_timeout='4',boot_guard='0',api_enabled='0')
  ub('uci','set',ubus_rpc_session=sid,config='proxy_guard',section='main',values=vals)
  def pg(m,**kw):return ub('proxy_guard',m,ubus_rpc_session=sid,**kw)
  res=pg('apply',confirm_flow=True)
  good(res.get('confirmation_required'), 'old configuration entered trial '+str(res.get('error','')))
  for i in range(55):
   tx=pg('setup_info').get('transaction') or {}
   if tx.get('phase')=='confirming' and tx.get('verification')=='monitor':
    result=pg('setup_confirm',id=tx['id'],token=tx['token'])
    good(result.get('ok'),'confirmed by owner')
    break
   time.sleep(1)
  else:raise AssertionError(('not confirmed',tx.get('verification'),tx.get('phase')))
  good(not pg('setup_info').get('transaction'),'no pending configuration before upgrade')
  good(sha(conf)==sha(P('/etc/proxy-guard/setup/confirmed')),'active data equals durable confirmed file')
  print('CONFIRMED',sha(conf))
  good(state()['enabled'] and not cmd('/etc/init.d/proxy-guard','running',check=False).returncode,'active monitor before transition')
  saved.write_text(json.dumps({'prev_sha':previous,'old':sha(conf),'original':run('uci','export','proxy_guard'),'protected':prior}))
  import threading
  print('BEFORE',pkg(),sha(conf),flush=True)
  ev=threading.Event(); t=threading.Thread(target=sample_files,args=(ev,)); t.start()
  try:rc=install()
  finally:ev.set();t.join()
  print('AFTER',pkg(),sha(conf),flush=True)
  if scene=='same':
   unchanged=sha(mod)==previous
   print('SAME_VERSION default_exit',rc,'hash_unchanged',unchanged)
   if unchanged:install(force=True)
  good(sha(mod)==manifest[str(mod).lstrip('/')],'new module matches verified package')
 data=json.loads(saved.read_text())
 if when=='before':
  for delay in (0,2,8,15):
   time.sleep(delay)
   stat=state()
   print('READBACK',delay,stat.get('phase'),stat.get('enabled'),run('uci','get','proxy_guard.main.enabled'))
   (out/f'upgrade-{delay}.uci').write_text(run('uci','export','proxy_guard'))
   (out/f'upgrade-{delay}.json').write_text(json.dumps(stat))
   print(cmd('sh','-c','ls -la /etc/config/proxy_guard*;sha256sum /etc/config/proxy_guard*; /etc/init.d/proxy-guard status; cat /etc/opkg.conf 2>/dev/null',check=False).stdout)
   if stat.get('enabled'):break
  (out/'upgrade-syslog').write_text(run('logread'))
 verify(True)
 good(snapshot()==data['protected'],'network, firewall and DHCP unchanged')
 current=run('uci','export','proxy_guard')
 (out/(when+'.uci')).write_text(current+'\n')
 print('same_bytes',sha(conf)==data['old'],'same_uci',data['original']==current)
 if scene!='legacy':
  good(data['original']==current,'complete UCI export retained')
 for k,v in [('enabled','1'),('mode','monitor'),('socks_port','11171'),('check_mode','public'),('public_hb_timeout','4'),('api_enabled','0')]:
  good(run('uci','get','proxy_guard.main.'+k)==v,'retained '+k)
 good(not P('/etc/proxy-guard/setup/pending.json').exists(),'no unresolved trial')
 if when=='after':uninstall()

if __name__=='__main__':main()
