if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from stage import *
import concurrent.futures
def observe(kind):
 fw='ow24';g=Guest(fw,'perf-'+kind,PREP/(fw+'-'+kind+'.qcow2'),[V/'base/metric.raw'],cpu=2,mem=1280,bucket='perf')
 try:
  g.boot()
  g.do('set -e; test -f /etc/pgvm-fixture; test -z "$(ip route show default)"; mkdir -p /mnt/perf; mount -o ro /dev/vdb /mnt/perf; test -e /mnt/perf/meter.py; cat /etc/openwrt_release; cat /proc/sys/kernel/random/boot_id','env.txt')
  if kind=='guard':g.do('test "$(uci get proxy_guard.main.enabled)" = 0 && ubus call proxy_guard status','status.json')
  else:g.do('test ! -f /usr/libexec/proxy-guard')
  s=g.do('python3 -B /mnt/perf/meter.py','meter.json',200)
  rec=json.loads(s);g.rec['performance']={k:v for k,v in rec.items()if k!='samples'}
  g.rec['ok']=True;print(kind,g.rec['performance'])
 finally:g.stop()
with concurrent.futures.ThreadPoolExecutor(2)as pool:list(pool.map(observe,['deps','guard']))
