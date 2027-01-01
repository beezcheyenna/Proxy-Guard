if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runner import Machine,BROWSER,log,time,sha
def drive(case,g):
 g.do("for f in ui.js form.js validation.js cbi.js; do cp /www/luci-static/resources/$f /mnt/out/ || true; done; cat /proc/uptime","widgets.txt")

 g.do('set -e; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload; /etc/init.d/uhttpd restart; cat /proc/uptime','ui-net.txt')
 # All page views and edits go through LuCI, management link has no upstream.
 if case.scene=='ui-flicker':
  path='/tmp/qa-net'
  args=' '.join(case.args)
  main='houseweb' if 'third' in case.args else 'house'
  cmd='( python3 -Bu /mnt/qa/guest/suite.py '+case.fw+' '+case.client+' '+main+' vless tcp native ping screen '+args+' 158; echo $? > /mnt/out/activity.rc ) </dev/null >/mnt/out/run.log 2>&1 &'
  g.do(cmd+' i=0; while ! test -e '+path+'/wait-ui && ! test -e /mnt/out/activity.rc && test $i -lt 398; do sleep 1; i=$((i+1)); done; tail -c 280 /mnt/out/run.log; test -e '+path+'/wait-ui','ready-to-watch.txt',430)
  b=Machine(case,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',g.drives[0]],True)
  b.boot()
  b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounted.txt')
  g.do('date -u; cat /proc/uptime; touch /tmp/qa-net/release-ui','begin.txt')
  try:b.do('sh /mnt/qa/ui/start.sh ui-flicker zh-CN >/mnt/out/browser.log 2>&1; r=$?; tail -c 480 /mnt/out/browser.log; exit $r','ui-tail.txt',340)
  finally:
   g.do('i=0; while ! test -f /mnt/out/activity.rc && test $i -lt 255; do sleep 1; i=$((i+1)); done; tail -c 250 /mnt/out/run.log; test "$(cat /mnt/out/activity.rc)" = 0','finished-web.txt',285)
  return
 if case.scene in ('ui-live','ui-board','ui-ghost','ui-current','ui-api','ui-retain4','ui-swap4'):
  scene='ui-live' if case.scene in ('ui-live','ui-ghost','ui-retain4')else 'dashboard vless tcp '+('current'if case.scene=='ui-current'else 'website'if 'website'in case.args else 'standard' if 'standard'in case.args else 'apitest' if case.scene=='ui-api'else 'public')
  g.do('python3 -Bu /mnt/qa/guest/suite.py '+case.fw+' '+case.client+' '+scene+' >/mnt/out/setup.log 2>&1; r=$?; tail -c 320 /mnt/out/setup.log; exit $r','ui-fixture.txt',390)
 b=Machine(case,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',g.drives[0]],True)
 b.boot()
 b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounted.txt')
 if case.scene=='ui-retain4':
  g.do('python3 -Bu /mnt/qa/ui/watch4.py seed '+case.args[0]+'; uci export proxy_guard','legacy.txt',90)
 if case.scene in ('ui-retain4','ui-swap4'):
  g.do('( python3 -Bu /mnt/qa/ui/watch4.py '+case.scene+' > /mnt/out/watch4.log 2>&1; echo $? >/mnt/out/watch4.rc ) </dev/null >/dev/null 2>&1 & i=0; while ! test -f /mnt/out/watch4.ready && ! test -f /mnt/out/watch4.rc && test $i -lt 24; do sleep 1; i=$((i+1)); done; test -f /mnt/out/watch4.ready','watch4-boot.txt',40)
 g.do('uci export proxy_guard; ubus call proxy_guard status','ui-before.txt')
 if case.scene=='ui-listproof':
  g.do('( python3 -Bu /mnt/qa/ui/lists_watch.py; echo $? >/mnt/out/lists.rc ) </dev/null >/mnt/out/lists.log 2>&1 & i=0; while ! test -e /mnt/out/lists.ready && ! test -e /mnt/out/lists.rc && test $i -lt 15; do sleep 1; i=$((i+1)); done; test -f /mnt/out/lists.ready','list-started.txt',30)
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
  if case.scene in ('ui-retain4','ui-swap4'):
   g.do('touch /tmp/qa-net/ui4-stop; i=0; while ! test -f /mnt/out/watch4.rc && test $i -lt 70; do sleep 1; i=$((i+1)); done; tail -c 400 /mnt/out/watch4.log; test "$(cat /mnt/out/watch4.rc)" = 0','watch4-exit.txt',82)
  if case.scene=='ui-listproof':
   g.do('touch /tmp/qa-lists-stop; i=0; while ! test -e /mnt/out/lists.rc && test $i -lt 15; do sleep 1; i=$((i+1)); done; cat /mnt/out/lists.log; test "$(cat /mnt/out/lists.rc)" = 0','list-finished.txt',26)
  if watch:watch.join()
  if case.scene=='ui-api':g.do('touch /tmp/qa-net/stop; sleep 3; cat /proc/uptime','api-done.txt')
  g.do('uci export proxy_guard; ubus call proxy_guard status; cat /proc/uptime','ui-after.txt')
 if errors:raise errors[0]

