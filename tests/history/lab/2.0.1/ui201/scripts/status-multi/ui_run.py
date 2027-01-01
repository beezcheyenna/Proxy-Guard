if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runner import Machine,BROWSER,log,time,sha
def drive(case,g):
 g.do('set -e; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload; /etc/init.d/uhttpd restart; cat /proc/uptime','ui-net.txt')
 if case.scene in ('ui-live','ui-board','ui-ghost','ui-current','ui-api'):
  scene='ui-live' if case.scene in ('ui-live','ui-ghost')else 'dashboard vless tcp '+('current'if case.scene=='ui-current'else 'website'if 'website'in case.args else 'standard' if 'standard'in case.args else 'apitest' if case.scene=='ui-api'else 'public')
  g.do('python3 -Bu /mnt/qa/guest/suite.py '+case.fw+' '+case.client+' '+scene+' >/mnt/out/setup.log 2>&1; r=$?; tail -c 320 /mnt/out/setup.log; exit $r','ui-fixture.txt',390)
 b=Machine(case,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',g.drives[0]],True)
 b.boot()
 b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounted.txt')
 g.do('ubus call proxy_guard status','ui-before.txt')
 g.do('sh /mnt/qa/guest/timeline.sh </dev/null >/mnt/out/sampling.log 2>&1 & echo tracking','watch.txt')
 b.do('(sh /mnt/qa/ui/start.sh ui-current >/mnt/out/browser.log 2>&1; echo $? > /tmp/qa-done) </dev/null >/tmp/ui.log 2>&1 & echo started','start.txt')
 try:
  for i in range(32):
   q=b.do('for i in $(seq 1 165); do if test -f /tmp/qa-done; then echo "finished $(cat /tmp/qa-done)"; break; fi; if test -e /tmp/qa-request; then cat /tmp/qa-request; break; fi; sleep 1; done',f'request-{i}.txt',185)
   import re
   messages=[z.strip() for z in q.splitlines() if re.fullmatch(r'(?:read|change|timer|finished) [a-z0-9-]+',z.strip())]
   assert len(messages)==1,messages
   q=messages[0]
   if q.startswith('finished'):break
   action,stage=q.split()
   assert action in ('read','change','timer') and stage.replace('-','').isalnum()
   cmd='python3 -Bu /mnt/qa/guest/checkstage.py '+case.fw+' '+case.client+' live-status '+q
   result=g.do(cmd,f'stage-{i}-{stage}.txt',130)
   log('status-step',q,(result.splitlines()or['ok'])[-1])
   b.do('rm /tmp/qa-request')
  else:raise RuntimeError('unbounded stage sequence')
  b.do('tail -c 490 /mnt/out/browser.log; test "$(cat /tmp/qa-done)" = 0','ui-tail.txt',50)
 finally:
  g.do('touch /tmp/end-sampling; sleep 1; ubus call proxy_guard status; cat /proc/uptime','ui-after.txt')

