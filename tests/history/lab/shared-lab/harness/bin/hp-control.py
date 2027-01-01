"""iStoreOS isolated, clean guest, check upstream HomeProxy TUN stop status."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
fw='is25'
g=Guest(fw,'hp-control',PREP/(fw+'-deps.qcow2'),media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1280,bucket='controls')
img=evidence(g)
try:
 phase(g,'boot');g.boot();init(g)
 g.do('set -e; test ! -e /usr/libexec/proxy-guard; test ! -e /etc/init.d/proxy-guard; test ! -e /etc/config/proxy_guard; echo no-guard; cat /proc/uptime','no-guard.txt')
 client_install(g,'hpt')
 g.do('set -e; test ! -e /usr/libexec/proxy-guard; test ! -e /etc/init.d/proxy-guard; test ! -e /etc/config/proxy_guard; echo still-no-guard; cat /proc/uptime; cat /etc/rc.common; cat /etc/init.d/homeproxy','init.txt')
 import base64
 script="""set -e
 dev=$(uci -q get homeproxy.infra.tun_name || echo singtun0)
 echo device=$dev
 for round in 1 2 3 4 5 6 7 8; do
  if test "$round" -gt 1;then /etc/init.d/homeproxy start; fi
  i=0
  while ! ip link show dev "$dev" >/dev/null 2>&1;do i=$((i+1));test "$i" -lt 40 || { ip link show; exit 2; };sleep 1;done
  sleep 4
  ip link show dev "$dev"
  cat /proc/uptime
  ret=0
  /etc/init.d/homeproxy stop || ret=$?
  sleep 2
  gone=0
  ip link show dev "$dev" >/dev/null 2>&1 || gone=1
  echo SAMPLE round=$round rc=$ret gone=$gone
  test "$gone" = 1 || exit 4
 done
 test ! -e /usr/libexec/proxy-guard; test ! -e /etc/config/proxy_guard; echo completed-clean"""
 step(g,'control','echo '+base64.b64encode(script.encode()).decode()+' | base64 -d | sh',640)
 g.rec['ok']=True
except BaseException as e:
 g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
finally:
 try:capture(g)
 except BaseException as e:g.rec['capture_error']=str(e)
 g.stop()
 try:export(g,img)
 except Exception as e:g.rec['export_error']=str(e)
 g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
print(g.id,g.rec['ok'],g.rec.get('error',''))
