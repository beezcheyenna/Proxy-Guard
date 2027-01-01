if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from armhost import *
ver,family,suffix=sys.argv[1:4]
assert ver in ('24','25') and family in ('g','a53','a72','a76') and suffix.isalnum()
fw='arm'+ver;tag=O.name
roots=sorted((O/'arm').glob(fw+'-full'+tag+family+'-*'))
assert len(roots)==2
prior=json.loads((roots[1]/'manifest.json').read_text())
base=P(prior['base']);assert prior['ok'] and (prior['powered_off'] and prior['status']==0) and sha(base)==prior['base_sha256']
os.environ['ARMCPU']=prior['cpu']
media=P(os.environ['W'])/'vm/base'/('arm-active-'+suffix+'.raw')
(O/'arm-active').mkdir(exist_ok=True)
g=Guest(fw,'active'+family+'-'+suffix,base,[media],bucket='arm-active')
g.rec.update(sha256=sha(media),base_sha256=sha(base),family=family,ancestor=roots[0].name,source=roots[1].name)
try:
 g.boot()
 print(g.do('set -e; uname -a; cat /etc/openwrt_release;ls /sys/class/net; test -z "$(ip route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/pg; mount -t ext4 -o ro /dev/vdb /mnt/pg; test -e /mnt/pg/ARM-ONLY;cat /proc/uptime','identity.log'))
 rc,textout=g.cmd('sh /mnt/pg/active.sh >/tmp/active.log 2>&1; rc=$?;tail -n 120 /tmp/active.log;exit $rc',620)
 (g.ev/'active.log').write_text(textout)
 print(textout[-1150:])
 log=g.do('logread|tail -n 115;dmesg|tail -n 15','system.log')
 assert not re.search(r'segfault|uncaught exception|general protection fault|unhandled.*fault',log,re.I)
 assert not rc and textout.count('PASS allowing matches nftables')==2 and 'PASS blocked matches nftables' in textout
 assert 'PASS observed requests for both targets in each state'in textout
 g.rec['ok']=True
finally:
 g.stop()
check(g.rec['powered_off'] and g.rec['status']==0,'unclean shutdown')
run('qemu-img','check','-q',g.disk)
assert sha(base)==prior['base_sha256']
print(g.id,'OK')
