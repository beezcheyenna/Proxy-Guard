# Archived x86_64 lab sources for a direct upgrade from 2.0.1-r2 to 2.1.0-r8.
# This sanitized copy has not been run. Use only a disposable, disconnected KVM lab.
# Host prerequisites include Linux, Python 3.11+, QEMU/KVM and e2fsprogs.
# Keep this tree in projects/direct-upgrade under a short, marked PG_LAB_ROOT.
# Provide empty logs, staging and runs directories, plus read-only prepared
# images named prepared/<firmware>-deps.qcow2. Keep the checkout outside the lab.
# Supply verified x86_64 packages in media/old and media/new, and the old
# release public key in media/old. Copy tests/vm/native_heartbeat_api.py
# from the matching checkout into kit. The other shared inputs live there.
# Guest images need the lab markers, Python, OpenSSL, ip netns and the
# platform's package tools, LuCI, shell utilities and firewall dependencies.
# The launcher changes a guest and reboots it. Keep all run outputs private.
# For an earlier variant, stage just that variant's direct.py in the lab kit.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')
if __name__ != '__main__':
    raise SystemExit('This historical entry point must not be imported.')
from pathlib import Path as _Path
import os as _os
_lab_root = _Path(_os.environ.get('PG_LAB_ROOT', ''))
_work = _Path(__file__).resolve().parent
if (not _lab_root.is_absolute() or str(_lab_root) == '/' or _lab_root.resolve() != _lab_root
        or not __import__('re').fullmatch(r'/[a-zA-Z0-9_./-]+', str(_lab_root))
        or not (_lab_root / '.proxy-guard-test-root').is_file()
        or _work != _lab_root / 'projects' / 'direct-upgrade'):
    raise SystemExit('Use a marked, disconnected lab with a separate direct-upgrade work directory.')
from runtime8 import *
from concurrent.futures import ThreadPoolExecutor
def run(fw,scenario):
 assert fw in FW and scenario in ('disabled','monitor','healthy','apiblock','outage','pilot')
 os.environ.update(CAP7='8',GROUP7='direct-'+scenario)
 with Case(fw,'none',scenario) as c:
  typ='ipk' if fw.endswith('24') else 'apk'
  stage=c.tmp/'kit';stage.mkdir()
  entry=Q/'pilot.direct.py' if scenario=='pilot' else Q/'kit/direct.py'
  shutil.copyfile(entry,stage/'direct.py')
  inputs=['heartbeat_network_fixture.py','native_heartbeat_api.py']
  if scenario!='pilot':inputs+=['wire.py','apk.json','ipk.json']
  for leaf in inputs:shutil.copyfile(Q/'kit'/leaf,stage/leaf)
  assert sha(stage/'native_heartbeat_api.py')=='5f11fd82b98f2cd98ee6ca65234e61e57255554eb166f21d8fee4c11b6af0786'
  for part in (['old'] if scenario=='pilot' else ['old','new']):
   folder=Q/'media'/part
   f,=list(folder.glob('*x86_64.'+typ))
   (stage/part).mkdir()
   shutil.copyfile(f,stage/part/f.name)
   c.info[part]=dict(file=f.name,sha256=sha(f))
  shutil.copyfile(Q/'media/old/proxy-guard-local.pem',stage/'proxy-guard-local.pem')
  text=''.join(sha(f)+'  '+str(f.relative_to(stage))+'\n' for f in sorted(stage.rglob('*')) if f.is_file())
  (stage/'media.sha256').write_text(text);(c.path/'media.sha256').write_text(text)
  kit=c.tmp/'kit.raw';image(kit,24,stage)
  g=Machine(c,fw,base(fw),[kit]);g.boot()
  def mount(when):
   report=g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/pg-test /mnt/pg-evidence; mount -o ro /dev/vdb /mnt/pg-test; mount /dev/vdc /mnt/pg-evidence; cd /mnt/pg-test; sha256sum -c media.sha256 >/tmp/verified; cat /etc/openwrt_release; uname -r; cat /proc/sys/kernel/random/boot_id; df -h /; command -v python3; command -v openssl; command -v curl','mount-'+when+'.txt')
   log(fw,scenario,when,report.splitlines()[:2])
  def step(when):
   log(fw,scenario,when,'start')
   rc,s=g.command('cd /mnt/pg-test && PG_HISTORY=disconnected python3 -Bu direct.py '+scenario+' '+when+' >/mnt/pg-evidence/'+when+'.log 2>&1; x=$?; sync; tail -n 12 /mnt/pg-evidence/'+when+'.log; exit $x',430)
   (g.path/(when+'.txt')).write_text(s+'\n')
   c.info.setdefault('steps',{})[when]=rc;c.record()
   log(fw,scenario,when,rc,s[-350:])
   if rc:raise RuntimeError(when+' failed '+str(rc))
  mount('start')
  g.do('test ! -e /etc/config/proxy_guard && test ! -e /usr/libexec/proxy-guard-core && test ! -e /usr/libexec/rpcd/proxy_guard','clean.txt')
  step('transition')
  if scenario!='pilot':
   before=g.do('sync;cat /proc/sys/kernel/random/boot_id','pre-boot.txt')
   g.sock.sendall(b'reboot\r')
   deadline=time.monotonic()+120
   collected=b""
   while time.monotonic()<deadline:
    collected=(collected+g.read(.55))[-60000:]
    if b'Linux version ' in collected or b'Please press Enter to activate this console' in collected:break
   else:raise TimeoutError("guest kernel reboot not observed")
   time.sleep(2)
   g.sock.sendall(b'\r')
   for attempt in range(3):
    g.wait_ready()
    after=g.do('cat /proc/sys/kernel/random/boot_id','post-boot.txt')
    if after!=before:break
    time.sleep(7)
   assert len(before)==len(after)==36 and before!=after,(before,after)
   mount('reboot')
   c.info['rebooted']=True;c.record()
   step('recovery')
  c.info['verified']=True
 return c.info['result']=='executed'
if __name__=='__main__':
 scenario=sys.argv[1];guests=sys.argv[2:]
 assert guests and len(set(guests))==len(guests) and set(guests)<=set(FW)
 with ThreadPoolExecutor(max_workers=3) as pool:
  jobs={fw:pool.submit(run,fw,scenario) for fw in guests}
  ok=[]
  for fw,j in jobs.items():
   try:ok.append(j.result())
   except Exception:traceback.print_exc();ok.append(False)
 sys.exit(0 if all(ok) else 1)
