if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runner import Machine,BROWSER
def drive(case,g):
 assert case.scene=='ui-guide6' and case.fw=='is24' and case.client=='none'
 g.do('set -e; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload; /etc/init.d/uhttpd restart; cat /proc/uptime','ui-net.txt')
 b=Machine(case,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',g.drives[0]],True)
 b.boot()
 b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounted.txt')
 read='set -e; sha256sum /etc/config/proxy_guard; uci get proxy_guard.main.enabled; uci get proxy_guard.main.schedule_enabled; uci changes proxy_guard'
 before=g.do(read,'ui-before.txt')
 try:
  b.do('sh /mnt/qa/ui/start.sh ui-guide6 >/mnt/out/browser.log 2>&1; r=$?; tail -c 410 /mnt/out/browser.log; exit $r','ui-tail.txt',480)
 finally:
  after=g.do(read,'ui-after.txt')
  assert before.strip()==after.strip(),(before,after)
