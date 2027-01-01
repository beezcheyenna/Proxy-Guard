if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import base64,gzip,statistics
fw,kind,seconds=sys.argv[1:];seconds=int(seconds)
assert fw in FW and kind in ('absent','disabled')and 310<=seconds<=1250
assert P.cwd().name=='verified17'
signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
absent=kind=='absent'
base=P(os.environ['VROOT'])/'prepared'/(fw+'-deps.qcow2')if absent else PREP/(fw+'-guard.qcow2')
g=Guest(fw,'witness-'+kind,base,cpu=2,mem=1280,bucket='timing-control')
img=evidence(g)
script="""import time,os,json,sys
from pathlib import Path as P
assert P('/etc/pgvm-fixture').is_file()and P('/.proxy-guard-test-root').is_file()and P('/mnt/pg-evidence').is_mount()
sec=int(sys.argv[1])
start=time.monotonic();samples=0;nextrow=0
with open('/mnt/pg-evidence/ticks.jsonl','w')as f, open('/mnt/pg-evidence/counters.jsonl','w')as out:
 while time.monotonic()-start<sec:
  a=time.monotonic();utc=time.time();u=time.process_time();known=0
  for i in range(30000):known+=i
  assert known==449985000
  fin=time.monotonic()
  print(json.dumps([round(utc,6),round(a,6),round(fin-a,6),round(time.process_time()-u,6),round(time.clock_gettime(time.CLOCK_BOOTTIME),6)]),file=f)
  if a>=nextrow:
   nextrow=a+.9
   stat=P('/proc/stat').read_text().splitlines();cpu=[int(x)for x in stat[0].split()[1:]]
   counts=[l.split()[:2]for l in stat if l.startswith(('intr ','ctxt ','procs_running ','procs_blocked ','softirq '))]
   processes=[]
   for file in P('/proc').glob('[0-9]*/stat'):
    try:
     text=file.read_text()
     parts=text.rsplit(')',1)[1].split()
     if len(parts)>18:
      processes.append([int(file.parent.name),text.split('(',1)[1].rsplit(')',1)[0][:32],int(parts[11]),int(parts[12]),int(parts[19])])
    except (FileNotFoundError,OSError,IndexError,ValueError):continue
   print(json.dumps([utc,a,cpu,counts,processes],separators=(',',':')),file=out)
  samples+=1;time.sleep(max(0,.10-(time.monotonic()-a)))
print('PASS samples',samples)
"""
try:
 g.rec.update(control=kind,host_cpus=sorted(os.sched_getaffinity(0)),base_sha256=sha(base),duration=seconds,workload=hashlib.sha256(script.encode()).hexdigest())
 g.boot()
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)";test -e /etc/pgvm-fixture; mkdir -p /mnt/pg-evidence;mount -t ext4 /dev/vdb /mnt/pg-evidence;cat /etc/openwrt_release;uname -r;cat /proc/uptime','identity.log',60)
 if absent:
  g.do('set -e;test ! -e /etc/init.d/proxy-guard; test ! -e /usr/libexec/proxy-guard-core; test ! -e /usr/lib/proxy-guard;test ! -e /etc/config/proxy_guard')
  pkgs=g.do('if command -v apk >/dev/null; then apk --no-network list --installed;else opkg list-installed;fi','installed.log',60)
  assert not re.search('proxy[-_]guard',pkgs,re.I)
 else:
  g.do('set -e; test -x /usr/libexec/proxy-guard-core; test "$(uci get proxy_guard.main.enabled)" = 0; ubus call proxy_guard status|grep enforcement','disabled.log')
 packed=base64.b64encode(gzip.compress(script.encode())).decode()
 g.do('set -e; echo '+packed+'|base64 -d|gzip -d >/tmp/sample26.py;echo "'+g.rec['workload']+'  /tmp/sample26.py"|sha256sum -c -','codecheck.log')
 g.rec.update(sample_start=time.time());save(g.ev/'manifest.json',g.rec)
 result=g.do('python3 -Bu /tmp/sample26.py '+str(seconds),'samples.log',seconds+200)
 assert 'PASS samples' in result
 g.rec.update(sample_end=time.time())
 g.do("set -e;dmesg |grep -E 'clocksource|timekeeping|time jump|watchdog|stall|blocked for' >/mnt/pg-evidence/clock.log||:;sync;umount /mnt/pg-evidence","end.log",75)
 g.rec['ok']=True
finally:
 g.stop()
 try:export(g,img)
 except BaseException as e:g.rec['export_error']=str(e)
 save(g.ev/'manifest.json',g.rec)
assert g.rec['powered_off']and g.rec['status']==0 and not g.rec.get('export_error')and g.rec['ok']
e=g.ev/'evidence'
p=e/'ticks.jsonl';t=[json.loads(x)for x in p.read_bytes().splitlines()]
assert len(t)>seconds and t[-1][1]-t[0][1]>seconds-20
a=[b[1]-a[1]for a,b in zip(t,t[1:])]
save(g.ev/'summary.json',dict(samples=len(t),ticks=sha(p),counters=sha(e/'counters.jsonl'),max_gap=round(max(a),4),median=round(statistics.median(a),5),max_compute=max(z[2]for z in t),max_cpu=max(z[3]for z in t),gaps_over_second=sum(x>=1 for x in a)))
print(g.id,'OK',len(t),max(a),sum(x>=1 for x in a))
