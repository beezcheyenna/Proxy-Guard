if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
fw,role=sys.argv[1:]
phase_name=role.removeprefix('checkpoint_')
assert fw in ('ow24','ow25') and phase_name in ('awaiting_user','confirmed_decision','interrupted_rollback','unreadable_journal')
volumes=media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()]
def create(label,base):
 g=Guest(fw,label,base,volumes,cpu=2,mem=1280,bucket='runs')
 g.rec.update(checkpoint=phase_name,test=role)
 return g
g=create('interrupt-'+phase_name,PREP/(fw+'-guard.qcow2'))
img=evidence(g)
try:
 phase(g,'boot');g.boot();init(g)
 step(g,'integrity','sh /mnt/pg-test/verify.sh',115)
 step(g,'before','PG_TEST_BOOT_PHASE='+phase_name+' python3 -Bu native_boot_transaction.py',150)
 g.do('set -e; test -s /mnt/pg-evidence/reboot-required; test -s /etc/proxy-guard/setup/pending.json; sync;umount /mnt/pg-evidence;sync;cat /proc/sys/kernel/random/boot_id','prior-boot.txt')
 phase(g,'abrupt-power-loss')
 g.qmp('quit');g.proc.wait(15)
 g.rec.update(ok=True,intentional_hard_stop=True)
finally:
 g.stop()
assert g.rec['ok'] and g.rec['stopped'] and g.rec['status']==0 and not g.rec.get('powered_off')
run('qemu-img','check','-q',g.disk)
g.disk.chmod(0o400)
previous=g
g=create(role,previous.disk)
g.rec.update(prior=previous.id,prior_sha=sha(previous.disk));evidence(g,img)
try:
 phase(g,'restart');g.boot();init(g)
 step(g,'test','python3 -Bu native_boot_transaction.py --after',205)
 step(g,'integrity','set -e; python3 -B /mnt/pg-test/check.py; test "$(/usr/libexec/proxy-guard-core check)" = 2.0.0; test -z "$(ip route show default)"; test -z "$(ip -6 route show default)"; if nft list table inet proxy_guard >/dev/null 2>&1;then exit 2;fi',120)
 g.rec['ok']=True
finally:
 try:capture(g)
 finally:g.stop();export(g,img)
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
run('qemu-img','check','-q',g.disk)
p=json.load((g.ev/'evidence/boot-recovery.json').open())
assert p['ok'] and p['boot']!=p['checkpoint']['initial_boot'] and p['checkpoint']['checkpoint']==phase_name
phase(g,'verified')
print(g.id,g.rec['ok'])
