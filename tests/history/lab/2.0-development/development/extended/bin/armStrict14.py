if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from armhost import *
ver,tag=sys.argv[1:3]
fw='arm'+ver
root=P(os.environ['W'])/'vm/base'
media=root/f'arm-{ver}-{tag}.raw'
base=root/(fw+'.raw')
if len(sys.argv)>3:base=P(sys.argv[3])
g=Guest(fw,'full'+tag,base,[media],bucket='arm-startup')
g.rec.update(sha256=sha(media),base_sha256=sha(base))
try:
 g.boot()
 print(g.do('set -e; uname -a;cat /etc/openwrt_release;ls /sys/class/net;test -z "$(ip route show default)";test -z "$(ip -6 route show default)";mkdir -p /mnt/pg;mount -t ext4 -o ro /dev/vdb /mnt/pg;df -h /;cat /proc/uptime','identity.log'))
 if len(sys.argv)==3:
  rc,o=g.cmd('sh /mnt/pg/install.sh >/tmp/pg-arm-install 2>&1; r=$?; tail -n 320 /tmp/pg-arm-install; exit $r',420)
  (g.ev/'install.log').write_text(o)
  print(o)
  if rc:
   g.do('ls -1 /var/run/proxy-guard/; logread|tail -80','failed-start.log')
   g.do("lua -e 'local n=require \"proxy_guard_native\"; print(n.uptime(),not not n.session(true),not not n.nft_query(\"tables\"),n.resources().process_count)'","postcheck.log")
  assert not rc
 else:
  print(g.do('for i in $(seq 1 65); do [ -s /var/run/proxy-guard/worker-health.json ] && [ -s /var/run/proxy-guard/heartbeat-health.json ] && [ -s /var/run/proxy-guard/supervision.json ] && { echo "ready after $i polls";cat /proc/uptime;exit 0; }; sleep 1; done; logread|tail -40;exit 1',"readiness.log",130))
  print(g.do('set -e; /usr/libexec/proxy-guard-core check; ubus -t 20 call proxy_guard status |grep -E "version|enforcement"; lua -e \'local n=require "proxy_guard_native";assert(n.session(true))\'','boot.log',90))
  print(g.do('set -e; if command -v apk >/dev/null;then apk --no-network --repositories-file /dev/null del luci-app-proxy-guard;else opkg remove luci-app-proxy-guard;fi; test ! -e /usr/libexec/proxy-guard-core;test ! -e /usr/lib/ucode/proxy_guard_observe.so;test ! -e /usr/lib/lua/proxy_guard_native.so;! nft list tables | grep proxy_guard','uninstall.log',240))
 log=g.do('logread|tail -n160;dmesg|tail -n 15','system.log')
 assert not re.search(r'segfault|uncaught exception|general protection fault|unhandled.*fault',log,re.I)
 g.rec['ok']=True
finally:
 g.stop()
check(g.rec['powered_off'] and g.rec['status']==0,'unclean shutdown')
run('qemu-img','check','-q',g.disk)
if len(sys.argv)==3:
 g.disk.chmod(0o400)
 run('python3','-Bu','bin/armStrict14.py',ver,tag,g.disk)
print(g.id,'OK')
