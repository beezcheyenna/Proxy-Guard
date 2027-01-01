if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from armhost import *
import gzip,base64,re
ver,tag=sys.argv[1:3]
assert ver in ('24','25') and tag=='v14a76' and len(sys.argv)==3
fw='arm'+ver
root=P(os.environ['W'])/'vm/base'
media=root/f'arm-{ver}-{tag}.raw'
base=root/(fw+'.raw')
if len(sys.argv)>3:base=P(sys.argv[3])
g=Guest(fw,'observed'+tag,base,[media],bucket='arm-instrumented')
g.rec.update(sha256=sha(media),base_sha256=sha(base))
try:
 g.boot()
 print(g.do('set -e; uname -a;cat /etc/openwrt_release;ls /sys/class/net;test -z "$(ip route show default)";test -z "$(ip -6 route show default)";mkdir -p /mnt/pg;mount -t ext4 -o ro /dev/vdb /mnt/pg;df -h /;cat /proc/uptime','identity.log'))
 assert os.environ.get('ARMCPU')=='cortex-a76'
 file=P(os.environ['W'])/'opt/proto/observeArm14.lua';g.rec['probe_sha256']=sha(file)
 g.do("set -e; sed '/^\\/etc\\/init.d\\/proxy-guard start$/,$d' /mnt/pg/install.sh >/tmp/test-install; grep -q 'PASS core check' /tmp/test-install; sh /tmp/test-install > /tmp/install.log 2>&1; tail -n 10 /tmp/install.log",'install.log',420)
 body=base64.b64encode(gzip.compress(file.read_bytes(),mtime=0)).decode()
 g.do('set -e; echo '+body+' |base64 -d|gzip -d >/tmp/test-lua;echo "'+sha(file)+'  /tmp/test-lua" | sha256sum -c -','observer.log')
 measurements=[]
 for i in range(1,13):
  cmd="set -e; u="+str(i)+"; lua /tmp/test-lua $u > /tmp/observed-$u 2>&1 & child=$!; for x in $(seq 1 10);do [ ! -f /tmp/control-$u-observing ]||break;sleep 1;done;test -f /tmp/control-$u-observing;/etc/init.d/proxy-guard start;wait $child;ubus -t 15 call proxy_guard status |grep -q '\"off\"'"
  rc,t=g.cmd(cmd,150)
  data=g.do("cat /tmp/observed-"+str(i),"cycle-%02d.log"%i)
  if rc:
   print('failed',i,rc,t[-260:],data[-560:])
   g.do('ls -l /var/run/proxy-guard; logread |tail -60','failed.log')
   raise RuntimeError(('startup observer',i,rc))
  entry,=[json.loads(a)for a in data.splitlines()if a.startswith('{')and a.rstrip().endswith('}')]
  assert entry['cycle']==i and entry['ready']['session'] and entry['ready']['tables'] and entry['ready']['process_count']>=4
  print(i,'early',entry['first_worker']['session'],entry['first_worker']['tables'],entry['first_worker']['process_count'],'full',entry['first_health']['session'],round(entry['ready']['ts']-entry['first_worker']['ts'],3))
  measurements.append(entry)
  g.do('set -e; /etc/init.d/proxy-guard stop; for x in $(seq 1 25);do if ! /etc/init.d/proxy-guard running;then exit 0;fi; sleep 1;done; exit 1','stop-%02d.log'%i,120)
 (g.ev/'measurements.json').write_text(json.dumps(measurements,indent=1))
 g.do('set -e; if command -v apk >/dev/null;then apk --no-network --repositories-file /dev/null del luci-app-proxy-guard;else opkg remove luci-app-proxy-guard;fi;test ! -e /usr/libexec/proxy-guard-core','uninstall.log',240)
 syslog=g.do('logread|tail -n 100;dmesg|tail -n 6','system.log')
 assert not re.search(r'segfault|uncaught exception|general protection fault|unhandled.*fault',syslog,re.I)
 g.rec['ok']=True
finally:
 g.stop()
check(g.rec['powered_off'] and g.rec['status']==0,'unclean shutdown')
run('qemu-img','check','-q',g.disk)
print(g.id,'OK')
