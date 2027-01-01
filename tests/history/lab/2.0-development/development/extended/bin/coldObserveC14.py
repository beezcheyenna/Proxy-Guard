if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from armhost import *
import re
ver,tag=sys.argv[1:3]
assert ver in ('24','25') and tag in ('v14g','v14a53','v14a72','v14a76') and len(sys.argv)==3
fw='arm'+ver
root=P(os.environ['W'])/'vm/base'
media=root/f'arm-{ver}-{tag}.raw'
base=root/(fw+'.raw')
if len(sys.argv)>3:base=P(sys.argv[3])
g=Guest(fw,'observed'+tag,base,[media],bucket='arm-fresh-c')
g.rec.update(sha256=sha(media),base_sha256=sha(base))
try:
 g.boot()
 print(g.do('set -e; uname -a;cat /etc/openwrt_release;ls /sys/class/net;test -z "$(ip route show default)";test -z "$(ip -6 route show default)";mkdir -p /mnt/pg;mount -t ext4 -o ro /dev/vdb /mnt/pg;df -h /;cat /proc/uptime','identity.log'))
 expected='cortex-'+('a53' if tag=='v14g' else tag[3:])
 assert os.environ.get('ARMCPU')==expected
 f=P(os.environ['W'])/'opt/proto/coldObserveC14.lua'
 g.rec.update(probe_sha256=sha(f))
 register='printf '+shlex.quote(r'%s\n')+' '+shlex.join(f.read_text().splitlines())+' >/tmp/per-call'
 assemble='set -e; '+register+'; echo "'+sha(f)+'  /tmp/per-call"|sha256sum -c -; p=/mnt/pg/install.sh; test "$(grep -c \'^lua -e .*proxy_guard_native\' "$p")" = 1; sed \'/^lua -e .*proxy_guard_native/,$d\' "$p" >/tmp/observed; echo "lua /tmp/per-call" >>/tmp/observed; sed -n \'/^lua -e .*proxy_guard_native/,$p\' "$p" >>/tmp/observed; sed \'/^lua \\/tmp\\/per-call$/d\' /tmp/observed|sha256sum;sha256sum "$p"'
 result=g.do(assemble,'observer.log',180)
 assert '/tmp/per-call: OK' in result
 digests=re.findall(r'(?m)^([0-9a-f]{64})\s+',result)
 assert len(digests)==2 and digests[0]==digests[1],result[-150:]
 g.rec.update(script_sha256=digests[0])
 msg=g.do('sh /tmp/observed >/tmp/report 2>&1; r=$?;tail -n 250 /tmp/report; exit $r','install.log',440)
 assert 'PASS core check' in msg and 'PASS disabled' in msg and 'PASS ARM native timed permit' in msg
 data,=[json.loads(l[9:])for l in msg.splitlines()if l.startswith('OBSERVED ')]
 print('first',data['first'],'polls',data['polls'],'ready after',round(data['ready']['time']-data['first']['time'],2))
 save(g.ev/'checks.json',data)
 g.do('set -e; if command -v apk >/dev/null;then apk --no-network --repositories-file /dev/null del luci-app-proxy-guard;else opkg remove luci-app-proxy-guard;fi; test ! -e /usr/libexec/proxy-guard-core;test ! -e /usr/lib/ucode/proxy_guard_observe.so;test ! -e /usr/lib/lua/proxy_guard_native.so;! nft list tables | grep proxy_guard','uninstall.log',240)
 syslog=g.do('logread|tail -n 120;dmesg|tail -n 10','system.log')
 assert not re.search(r'segfault|uncaught exception|general protection fault|unhandled.*fault',syslog,re.I)
 g.rec['ok']=True
finally:
 g.stop()
check(g.rec['powered_off'] and g.rec['status']==0,'unclean shutdown')
run('qemu-img','check','-q',g.disk)
print(g.id,'OK')
