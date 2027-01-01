if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
fw,role,combo,mode=sys.argv[1:]
assert fw in FW and role=='cold_boot' and names[combo] in ('passwall','nikki','homeproxy') and mode in ('public','web')
first=execute(fw,'cold_prepare',combo,mode)
assert first.rec['ok'] and first.rec['powered_off'] and first.rec['stopped'] and first.rec['status']==0
assert (first.ev/'evidence/reboot-required').is_file()
assert json.load((first.ev/'evidence/preboot/complete.json').open())['ok']
run('qemu-img','check','-q',first.disk)
first.disk.chmod(0o400)
img=P(first.rec['evidence_disk'])
g=Guest(fw,role+'-'+combo+'-'+mode,first.disk,media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1280,bucket='runs')
evidence(g,img)
g.rec.update(test=role,prior=first.id,combo=combo,mode=mode,prior_sha=sha(first.disk))
assert '-nic' in g.args and 'none'==g.args[g.args.index('-nic')+1] and g.args[g.args.index('-netdev')+1]=='stream,id=private,server=on,addr.type=unix,addr.path=lan.sock'
isolated="""set -e;test -e /etc/pgvm-fixture;test -e /.proxy-guard-test-root;test "$(cat /sys/class/net/eth0/address)" = 02:00:5e:01:01:01
ip netns list;ip -4 route;ip -6 route;cat /proc/sys/kernel/random/boot_id
if ip -4 route show default|grep -Ev '^default via 10[.]88[.]0[.]2 dev pgwan0( |$)';then exit 2;fi
if ip -6 route show default|grep -Ev ' dev pgwan0( |$)';then exit 2;fi"""
try:
 phase(g,'boot');g.boot()
 g.do((isolated+"""
mkdir -p /mnt/pg-test /mnt/deps /mnt/pg-clients /mnt/pg-evidence
mount -o ro /dev/vdb /mnt/pg-test
mount -o ro /dev/vdc /mnt/deps
mount -o ro /dev/vdd /mnt/pg-clients
mount /dev/vde /mnt/pg-evidence
test -f /mnt/pg-evidence/reboot-required""").replace("\n","; "),'prior.txt')
 step(g,'test','python3 -Bu native_cold_acceptance.py /mnt/pg-evidence/postboot',790)
 g.do(isolated.replace('\n','; ')+'; python3 -B /mnt/pg-test/check.py','final.txt')
 g.rec['ok']=True
except BaseException as e:
 g.rec.update(error=str(e));traceback.print_exc()
finally:
 try:capture(g)
 except BaseException as e:g.rec['capture_error']=str(e)
 g.stop();export(g,img)
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
assert json.load((g.ev/'evidence/postboot/complete.json').open())['ok']
run('qemu-img','check','-q',g.disk)
phase(g,'verified');print(g.id,g.rec['ok'])
