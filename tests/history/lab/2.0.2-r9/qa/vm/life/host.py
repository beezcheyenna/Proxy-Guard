if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
def mount(g):
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/pg-test /mnt/pg-evidence; mount -o ro /dev/vdb /mnt/pg-test; mount /dev/vdc /mnt/pg-evidence; cd /mnt/pg-test; sha256sum -c media.sha256 >/tmp/verified; ln -snf /mnt/pg-test/source /src; cat /etc/openwrt_release; uname -r; cat /proc/sys/kernel/random/boot_id; df -h /; command -v python3; command -v openssl; command -v curl','mount-'+str(time.time())+'.txt')
def reboot(g):
 before=g.do('cat /proc/sys/kernel/random/boot_id; sync','pre-boot.txt')
 g.sock.sendall(b'reboot\r')
 b=b''; deadline=time.monotonic()+135
 while time.monotonic()<deadline:
  b=(b+g.read(1))[-35000:]
  if b'Linux version ' in b or b'activate this console' in b:break
 else:raise TimeoutError('no reboot')
 g.wait_ready()
 after=g.do('cat /proc/sys/kernel/random/boot_id','post-boot.txt')
 assert len(before)==len(after)==36 and before!=after,(before,after)
 mount(g);g.case.info['rebooted']=True;g.case.record()
def run(fw,scene):
 os.environ['GROUP7']='life-'+fw+'-'+scene
 with Case(fw,'none','life-'+scene) as c:
  typ='ipk' if fw.endswith('24') else 'apk'
  stage=c.tmp/'kit';stage.mkdir()
  shutil.copy2(SRC/(typ+'.json'),stage/'files.json')
  for folder,source in [('',CAND),('previous',ROOT/'projects/2.0.1-2.0.2/candidate')]:
   d=stage/folder;d.mkdir(exist_ok=True)
   pkg=next(source.glob('luci-app-proxy-guard*.'+typ) if folder=='legacy' else source.glob('luci-app-proxy-guard*x86_64.'+typ))
   if folder!='legacy':
    for f in [pkg]:
     assert sha(f)+'  '+f.name in (source/'SHA256SUMS').read_text().splitlines()
   shutil.copy2(pkg,d/pkg.name)
  assert typ=='ipk' and sha(next(CAND.glob('*.ipk'))) == '5e64cc6e9793265c0f6dd59aa8bb9f3674bc26ae5e3ba99ad5234e037aa06d3b'
  assert sha(CAND/'SHA256SUMS')==(Q.parent/'checks/locked.sha256').read_text().strip()
  for d in ['package','tests']:shutil.copytree(Q.parent/'src'/d,stage/'source'/d)
  for f in SRC.glob('guest*'):shutil.copy2(f,stage/f.name)
  shutil.copytree(ROOT/'projects/2.0.1-2.0.2/inputs/ui/python',stage/'py');shutil.copy2(SRC/'test-env.sh',stage/'test-env.sh')
  media=''.join(sha(f)+'  '+str(f.relative_to(stage))+'\n' for f in sorted(stage.rglob('*')) if f.is_file())
  (stage/'media.sha256').write_text(media);(c.path/'media.sha256').write_text(media)
  kit=c.tmp/'kit.raw'
  image(kit,75,stage)
  g=Machine(c,fw,base(fw),[kit]);g.boot()
  mount(g);g.do('test ! -e /etc/config/proxy_guard && test ! -e /usr/libexec/proxy-guard && cat /etc/openwrt_release','clean.txt')
  def step(name,command,timeout=420,strict=True):
   log(fw,scene,name)
   r,s=g.command('cd /mnt/pg-test && ( '+command+' ) >/mnt/pg-evidence/'+name+'.log 2>&1; x=$?; tail -n 6 /mnt/pg-evidence/'+name+'.log; exit $x',timeout)
   (g.path/(name+'.txt')).write_text(s+'\n')
   c.info.setdefault('tests',{})[name]=r;c.record();log(name,r,s[-220:])
   if strict and r:raise RuntimeError(name+': '+s[-450:])
   return r
  if scene.startswith('fresh'):
   if fw=='is25':step('baseline',"""set -e; test ! -e /etc/config/proxy_guard; for i in 1 2 3 4 5 6 7; do echo SAMPLE $i; cat /proc/uptime; (cd /etc/config && sha256sum * 2>/dev/null || : ) > /mnt/pg-evidence/ctrl-$i; test ! -e /usr/libexec/proxy-guard; sleep 10; done; test ! -e /etc/config/proxy_guard; echo BEFORE_INSTALL""")
   step('fresh','PG_TEST_LOGIN=/tmp/pg-test-login.json sh guest-fresh.sh')
   step('modules','PG_SOURCE=/src sh /src/tests/native_modules.sh',strict=False)
   if scene!='freshquick':
    step('tls','PG_TEST_TLS_STAGE_TRACE=1 sh test-env.sh /src/tests/native_tls_policy.py',strict=False)
   reboot(g)
   step('restored','python3 -Bu guest-life.py fresh after')
  elif scene.startswith('boot-'):
   phase=scene[5:]
   step('before','python3 -Bu guest-life.py install before && PG_TEST_BOOT_PHASE='+phase+' python3 -Bu /src/tests/native_boot_transaction.py')
   reboot(g)
   step('after','python3 -Bu /src/tests/native_boot_transaction.py --after')
  elif scene.startswith('pending-'):
   step('before','python3 -Bu guest-life.py install before')
   step('pending','python3 -Bu guest-life.py pending '+scene[8:])
  else:
   step('upgrade','python3 -Bu guest-life.py '+scene+' before')
   reboot(g)
   step('after','python3 -Bu guest-life.py '+scene+' after')
  assert not any(c.info['tests'].values()),c.info['tests']
  c.info['verified']=True
if __name__=='__main__':
 os.environ['CAP7']='8'
 for arg in sys.argv[1:]:
  fw,scene=arg.split(':')
  try:run(fw,scene)
  except Exception:traceback.print_exc();raise

