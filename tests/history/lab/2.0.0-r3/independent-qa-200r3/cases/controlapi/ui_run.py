if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runner import Machine,BROWSER,log,time,sha
def drive(case,g):
 g.do('set -e; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload; /etc/init.d/uhttpd restart; cat /proc/uptime','ui-net.txt')
 # All page views and edits go through LuCI, management link has no upstream.
 if case.scene in ('ui-live','ui-board','ui-ghost','ui-current','ui-api'):
  scene='ui-live' if case.scene in ('ui-live','ui-ghost')else 'dashboard vless tcp '+('current'if case.scene=='ui-current'else 'website'if 'website'in case.args else 'standard' if 'standard'in case.args else 'apitest' if case.scene=='ui-api'else 'public')
  g.do('python3 -Bu /mnt/qa/guest/suite.py '+case.fw+' '+case.client+' '+scene+' >/mnt/out/setup.log 2>&1; r=$?; tail -c 320 /mnt/out/setup.log; exit $r','ui-fixture.txt',390)
 b=Machine(case,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',g.drives[0]],True)
 b.boot()
 b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounted.txt')
 g.do('uci export proxy_guard; ubus call proxy_guard status','ui-before.txt')
 if case.scene=='ui-api':
  g.do("python3 -Bu /mnt/qa/guest/traffic.py > /mnt/out/traffic.log 2>&1","watch-api.txt")
 watch=None;errors=[]
 if case.scene=='ui-board':
  import threading
  def track():
   try:g.do('python3 -Bu /mnt/qa/guest/suite.py '+case.fw+' '+case.client+' uitrack >/mnt/out/track.log 2>&1; r=$?; tail -c 320 /mnt/out/track.log; exit $r','tracking.txt',293)
   except Exception as e:errors.append(e)
  watch=threading.Thread(target=track);watch.start()
 try:
  b.do('sh /mnt/qa/ui/start.sh '+' '.join([case.scene,*case.args])+' >/mnt/out/browser.log 2>&1; r=$?; tail -c 410 /mnt/out/browser.log; exit $r','ui-tail.txt',840)
 finally:
  if watch:watch.join()
  if case.scene=='ui-api':g.do('touch /tmp/qa-net/stop; sleep 3; cat /proc/uptime','api-done.txt')
  g.do('uci export proxy_guard; ubus call proxy_guard status; cat /proc/uptime','ui-after.txt')
 if errors:raise errors[0]

