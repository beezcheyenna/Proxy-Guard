if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)

from runtime import *
import tarfile
from pathlib import Path as P
repo=P((_lab_root + '/projects/2.0.2-r7'))
fw,scenario=sys.argv[1:3]
assert fw in ['is24','ow24']
os.environ.update(GROUP7='upgrade-r7-'+fw+'-'+scenario)
with Case(fw,'none',scenario) as c:
 stage=c.tmp/'kit';stage.mkdir()
 for name,d,h in [('r6',(_lab_root + '/projects/2.0.2-r6/ipk'),'02d2869812faf3d166b7a72060ec1a12105654c91c2237a5b20c5dd37c8938c9'),('r7','candidate','c777148c738fbddd0dc1e3048869c31b50f59cab60802c0c175e896f579d9587')]:
  pkg=next((repo/d).glob('*.ipk'))
  assert sha(pkg)==h
  (stage/name).mkdir()
  shutil.copy2(pkg,stage/name/pkg.name)
  with tarfile.open(pkg) as f:
   with tarfile.open(fileobj=f.extractfile('./data.tar.gz')) as t:
    files={x.name.removeprefix('./'):hashlib.sha256(t.extractfile(x).read()).hexdigest() for x in t if x.isfile()}
   with tarfile.open(fileobj=f.extractfile('./control.tar.gz')) as t:
    for file in ['preinst','postinst','prerm','postrm']:
     (c.path/(name+'.'+file)).write_bytes(t.extractfile('./'+file).read())
  (stage/(name+'.json')).write_text(json.dumps(files))
 shutil.copy2(repo/'src/tests/native_heartbeat_api.py',stage/'native_heartbeat_api.py')
 for p in (Q.parent/'guest').iterdir():
  if p.is_file():shutil.copy2(p,stage/p.name)
 media=''.join(sha(f)+'  '+str(f.relative_to(stage))+'\n' for f in sorted(stage.rglob('*')) if f.is_file())
 (stage/'media.sha256').write_text(media);(c.path/'media.sha256').write_text(media)
 kit=c.tmp/'kit.raw';image(kit,26,stage)
 g=Machine(c,fw,base(fw),[kit]);g.boot()
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/pg-test /mnt/pg-evidence; mount -o ro /dev/vdb /mnt/pg-test; mount /dev/vdc /mnt/pg-evidence; cd /mnt/pg-test; sha256sum -c media.sha256 >/tmp/verified; cat /etc/openwrt_release; test ! -e /usr/lib/proxy-guard; command -v ubus','clean.txt')
 g.do('command -v strace || :; command -v python3 || :; cp /etc/rc.common /lib/functions/procd.sh /mnt/pg-evidence/','tools.txt')
 log('ready',fw,scenario)
 r,s=g.command('cd /mnt/pg-test && ( sh run.sh '+scenario+' ) >/mnt/pg-evidence/test.log 2>&1; x=$?; tail -n 9 /mnt/pg-evidence/test.log; sync; exit $x',360)
 (g.path/'results.txt').write_text(s+'\n')
 c.info['test_rc']=r;c.record();log(fw,scenario,r,s[-690:])
 g.do('test -z "$(ip -4 route show default)" && test -z "$(ip -6 route show default)" && cat /proc/uptime','finish.txt')
 if r:raise RuntimeError(s[-440:])
 c.info['verified']=True
