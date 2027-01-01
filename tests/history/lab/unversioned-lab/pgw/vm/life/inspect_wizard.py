if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)

from runtime import *
fw=sys.argv[1]
assert fw in ('is24','ow24')
os.environ.update(GROUP7='wizard-r5-'+fw)
repo=P((_lab_root + '/projects/2.0.2-r5'))
pkg=next((repo/'ipk').glob('*.ipk'))
assert sha(pkg)=='180074dcea738147290bab48d5720cc3b40bdbe8d9cbdaa30a8dc3ca9a880600'
with Case(fw,'none','wizard') as c:
 stage=c.tmp/'kit';stage.mkdir()
 shutil.copy2(pkg,stage/pkg.name)
 (stage/'sha256sums').write_text(sha(pkg)+'  '+pkg.name+'\n')
 kit=c.tmp/'kit.raw';image(kit,16,stage)
 g=Machine(c,fw,base(fw),[kit],True)
 g.boot()
 log('guest ready',fw)
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdb /mnt/qa; mount /dev/vdc /mnt/out; cd /mnt/qa; sha256sum -c sha256sums; cat /etc/openwrt_release; test ! -e /usr/lib/proxy-guard','clean.txt')
 g.do('set -e; opkg install /mnt/qa/*.ipk; opkg status luci-app-proxy-guard | grep -F "Version: 2.0.2-5"; uci -q get luci.main.mediaurlbase; /etc/init.d/rpcd restart; sha256sum /www/luci-static/resources/proxy_guard_setup.js /etc/config/proxy_guard','install.txt',135)
 g.do('set -e; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload; /etc/init.d/uhttpd restart; cat /proc/uptime','ui-net.txt')
 log('installed')
 for i in range(180):
  if (Q.parent/'ui/check.cjs').exists():break
  time.sleep(1)
 media=c.tmp/'ui';shutil.copytree(Q.parent/'ui',media)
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
 c.info['verified']=True
