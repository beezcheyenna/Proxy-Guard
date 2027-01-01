if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runner import Machine,BROWSER,log,time,sha
def drive(case,g):
 g.do('set -e; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload; /etc/init.d/uhttpd restart; cat /proc/uptime','ui-net.txt')
 # All page views and edits go through LuCI, management link has no upstream.
 b=Machine(case,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',g.drives[0]],True)
 b.boot()
 b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounted.txt')
 g.do('uci -q get luci.main.lang; ubus call proxy_guard status','ui-before.txt')
 b.do('(sh /mnt/qa/ui/start.sh ui-grid >/mnt/out/browser.log 2>&1; echo $? > /tmp/qa-done) </dev/null >/tmp/ui.log 2>&1 & echo started','start.txt')
 for i,lang in enumerate(['auto','auto','fa','ru','ja','en','zh_cn','auto']):
  b.do('for i in $(seq 1 80);do if test -s /tmp/qa-request; then break;fi; if test -e /tmp/qa-done;then tail -c 140 /mnt/out/browser.log;exit 1;fi; sleep 1;done;test "$(cat /tmp/qa-request)" = '+lang,'step-'+str(i)+'.txt',115)
  g.do('set -e; uci set luci.main.lang='+lang+'; uci commit luci; uci get luci.main.lang; cat /proc/uptime','lang-'+str(i)+'.txt')
  b.do('rm /tmp/qa-request')
 b.do('for i in $(seq 1 60);do test -f /tmp/qa-done && break;sleep 1;done;tail -c 350 /mnt/out/browser.log;test "$(cat /tmp/qa-done)" = 0','ui-tail.txt',95)
 g.do('uci get luci.main.lang; ubus call proxy_guard status','ui-after.txt')
