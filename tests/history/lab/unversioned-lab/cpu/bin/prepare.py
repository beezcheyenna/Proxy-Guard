if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
fw=sys.argv[1];assert fw in ('ow24','ow25')
base=P(os.environ['VROOT'])/'prepared'/(fw+'-guard.qcow2')
assert sha(base)==json.load(open(base.with_suffix('.json')))['sha256']
disk=PREP/(fw+'-perf.qcow2');assert not disk.exists()
g=Guest(fw,'prepare',base,media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()])
img=evidence(g)
try:
 phase(g,'boot');g.boot();init(g)
 step(g,'overlay','python3 -B /mnt/pg-test/runtime.py',120)
 step(g,'client-deps','sh /mnt/deps/install.sh client',280)
 step(g,'client-install','sh /mnt/pg-clients/install.sh pwx fixture',280)
 g.do('set -e; /etc/init.d/proxy-guard enable; /etc/init.d/proxy-guard-setup enable;sync;df -h /','prepared.txt')
 g.rec.update(ok=True)
finally:
 g.stop();export(g,img);save(g.ev/'manifest.json',g.rec)
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
run('qemu-img','check','-q',g.disk)
g.disk.rename(disk);disk.chmod(0o400)
g.rec.update(phase='finished',sha256=sha(disk))
save(g.ev/'manifest.json',g.rec);save(disk.with_suffix('.json'),g.rec)
