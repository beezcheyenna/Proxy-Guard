if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
fw=sys.argv[1]
assert fw in ('is24','ow24')
os.environ.update(GROUP7='save-r8-'+fw)
repo=Q.parent
pkg=next((repo/'candidate').glob('*.ipk'))
assert sha(pkg)==os.environ['PKGSHA']
with Case(fw,'none','save') as c:
 stage=c.tmp/'kit';stage.mkdir()
 shutil.copy2(pkg,stage/pkg.name)
 (stage/'sha256sums').write_text(sha(pkg)+'  '+pkg.name+'\n')
 if fw=='is24':
  old=next((repo/'old').glob('*.ipk'))
  assert sha(old)=='da91e9d06817564198d19d5e88b570cc372965049e706d28684be1a125fb75f8'
  (stage/'old').mkdir()
  shutil.copy2(old,stage/'old'/old.name)
  with (stage/'sha256sums').open('a') as f:f.write(sha(old)+'  old/'+old.name+'\n')
 kit=c.tmp/'kit.raw';image(kit,16,stage)
 g=Machine(c,fw,base(fw),[kit],True)
 g.boot()
 log('guest ready',fw)
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdb /mnt/qa; mount /dev/vdc /mnt/out; cd /mnt/qa; sha256sum -c sha256sums; cat /etc/openwrt_release; test ! -e /usr/lib/proxy-guard','clean.txt')
 if fw=='is24':
  g.do('set -e; opkg install /mnt/qa/old/*.ipk; opkg status luci-app-proxy-guard | grep -F "Version: 2.0.2-7"; sha256sum /etc/config/proxy_guard','previous.txt',120)
 g.do('set -e; opkg install /mnt/qa/*.ipk; opkg status luci-app-proxy-guard | grep -F "Version: 2.0.2-8"; uci -q get luci.main.mediaurlbase; /etc/init.d/rpcd restart; sha256sum /www/luci-static/resources/proxy_guard_setup.js /etc/config/proxy_guard','install.txt',135)
 g.do('set -e; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload; /etc/init.d/uhttpd restart; cat /proc/uptime','ui-net.txt')
 assert sha(repo/'src/package/root/www/luci-static/resources/proxy_guard_setup.js') in (g.path/'install.txt').read_text()
 if fw=='is24':assert (g.path/'previous.txt').read_text().splitlines()[-1]==(g.path/'install.txt').read_text().splitlines()[-1]
 log('installed')
 for i in range(180):
  if (Q.parent/'saveui/check.cjs').exists():break
  time.sleep(1)
 media=c.tmp/'ui';shutil.copytree(Q.parent/'saveui',media)
 (media/'sha256sums').write_text(''.join(sha(f)+'  ui/'+f.name+'\n' for f in media.iterdir()))
 (c.tmp/'disk').mkdir()
 shutil.move(str(media/'sha256sums'),str(c.tmp/'disk/sha256sums'))
 shutil.move(str(media),str(c.tmp/'disk/ui'))
 shots=c.tmp/'shots.raw';image(shots,16,c.tmp/'disk')
 b=Machine(c,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',shots],True)
 b.boot()
 log('browser ready')
 b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounted.txt')
 try:
  b.do('sh /mnt/qa/ui/start.sh wizard '+fw+' >/mnt/out/browser.log 2>&1; r=$?; tail -c 590 /mnt/out/browser.log; sync; exit $r','ui-tail.txt',350)
 finally:
  g.do('sha256sum /etc/config/proxy_guard; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"','after.txt')
 result=g.do('set -e; for k in enabled setup_complete mode socks_port sources4 ipv6_protect sources6 local4 local6 proxy_ports dns_ports; do echo "$k=$(uci -q get proxy_guard.main.$k)"; done','saved.txt')
 saved=dict(x.split('=',1) for x in result.splitlines() if '=' in x)
 for k,v in dict(enabled='0',setup_complete='1',mode='monitor',socks_port='1088',sources4='10.77.0.42/32',ipv6_protect='1',sources6='fd77:88::1/128 fd77:88::2/128',local4='10.77.0.0/24',local6='fd77:88::/64',proxy_ports='1070 1111 1112',dns_ports='53 5353').items():assert saved.get(k)==v,(k,saved.get(k),v)
 c.info['verified']=True
