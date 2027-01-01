if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
fw=sys.argv[1];assert fw in ('ow24','ow25')
disk=PREP/(fw+'-wakebase.qcow2')
assert not disk.exists()
g=Guest(fw,'wakebase',PREP/(fw+'-guard.qcow2'),media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()])
img=evidence(g)
try:
 phase(g,'boot');g.boot();init(g)
 step(g,'before','sh /mnt/pg-test/verify.sh',95)
 step(g,'client-deps','sh /mnt/deps/install.sh client',240)
 step(g,'post','sh /mnt/pg-test/verify.sh',95)
 g.rec.update(ok=True)
finally:
 g.stop();export(g,img)
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
run('qemu-img','check','-q',g.disk)
g.disk.rename(disk);disk.chmod(0o400)
g.rec.update(phase='finished',sha256=sha(disk))
save(g.ev/'manifest.json',g.rec);save(disk.with_suffix('.json'),g.rec)
