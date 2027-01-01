if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)

from lab import *
PREP=P((_lab_root + '/vm/proxy-guard/prepared'))
PREP.mkdir(exist_ok=True)
def media(fw):return [P((_lab_root + '/vm/proxy-guard/base'))/'driver-102.raw',D/'feeds'/('deps-'+fw+'.raw')]
def mounts(g,extras=''):
 g.do('set -e; test "$(cat /sys/class/net/eth0/address)" = 02:00:5e:01:01:01; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/pg-test /mnt/deps /mnt/pg-evidence /mnt/pg-clients; mount -t ext4 -o ro /dev/vdb /mnt/pg-test; mount -t ext4 -o ro /dev/vdc /mnt/deps; '+(extras or ':'))
def logged(g,cmd,file,timeout):
 rc,s=g.cmd(cmd+' >/tmp/pglab-'+file+' 2>&1; r=$?; tail -n 28 /tmp/pglab-'+file+'; exit $r',timeout)
 (g.ev/file).write_text(s+'\n')
 print(s[-430:])
 if rc:
  g.do('cat /tmp/pglab-'+file+'; df -h /; ls -l /etc/init.d/proxy-guard; uci -q get proxy_guard.main.enabled; logread | tail -35; true','full-'+file)
  raise RuntimeError('rc '+str(rc)+' '+file+' '+s[-300:])
def stage(fw,action):
 raw=P((_lab_root + '/vm/proxy-guard/base'))/(fw+('.raw' if fw.startswith('is') else '-room.raw'))
 base={'deps':raw,'guard':PREP/(fw+'-deps.qcow2'),'probe':PREP/(fw+'-guard.qcow2')}[action]
 dest=PREP/(fw+'-'+action+'.qcow2')
 if action!='probe' and dest.exists():
  print('Keeping',dest);return
 g=Guest(fw,action,base,media(fw))
 try:
  g.boot();g.inventory();mounts(g)
  if action=='deps':
   g.do('echo isolated >/etc/pgvm-fixture; echo isolated >/.proxy-guard-test-root')
   logged(g,'sh /mnt/deps/install.sh','deps.log',430)
   g.do('set -e; python3 -B -c "import ssl, http.server"; df -h /; ip -V','env-check.log')
  elif action=='guard':logged(g,'sh /mnt/pg-test/install.sh','guard.log',200)
  else:
   logged(g,'sh /mnt/pg-test/verify.sh','probe.log',120)
   g.do('set -e; ubus -t 8 list proxy_guard | grep -x proxy_guard; ubus -t 10 call proxy_guard status','status.json',25)
   g.do('ubus call session login \'{"username":"root","password":""}\' | grep -q ubus_rpc_session && echo Session-OK || echo Session-needs-password','session.txt')
  g.do('sync; df -h /; umount /mnt/deps; umount /mnt/pg-test','done.log',60)
  g.rec['ok']=True
 except BaseException as e:g.rec['error']=str(e);raise
 finally:g.stop()
 check(g.rec.get('powered_off') and g.rec['status']==0,'unsafe shutdown')
 run('qemu-img','check','-q',g.disk)
 if action!='probe':
  g.disk.chmod(0o400);os.link(g.disk,dest);g.disk.unlink()
  g.rec.update(prepared=str(dest),sha256=sha(dest));save(dest.with_suffix('.json'),g.rec);save(g.ev/'manifest.json',g.rec)
 else:
  save(PREP/(fw+'-probe.json'),g.rec)
 print(g.id,'OK',flush=True)
if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
 assert sys.argv[1] in FW
 for action in sys.argv[2:] or ['deps','guard','probe']:stage(sys.argv[1],action)
