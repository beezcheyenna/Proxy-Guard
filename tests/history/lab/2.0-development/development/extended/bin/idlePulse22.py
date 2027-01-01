if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from lab import *
import base64,statistics
fw=sys.argv[1];assert fw in ['ow24','ow25','im24','is25']
base=P(os.environ['VROOT'])/'prepared'/(fw+'-deps.qcow2')
g=Guest(fw,'timing-without-package',base,cpu=2,mem=1280,bucket='control')
signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
try:
 g.rec.update(control='no-proxy-guard',host_cpus=sorted(os.sched_getaffinity(0)),base_sha256=sha(base))
 g.boot()
 g.do("set -e; test ! -e /etc/init.d/proxy-guard; test ! -e /etc/init.d/proxy_guard; test ! -d /usr/lib/proxy-guard; test ! -e /etc/config/proxy_guard; test -z \"$(ip -4 route show default)\"; test -z \"$(ip -6 route show default)\"; command -v python3; uname -r; cat /etc/openwrt_release; cat /proc/uptime","identity.txt",60)
 pkgs=g.do('if command -v apk >/dev/null; then apk --no-network list --installed; else opkg list-installed; fi','installed.txt',60)
 assert not re.search('proxy[-_]guard',pkgs,re.I)
 script="""import time,json
start=time.monotonic()
samples=[]
while time.monotonic()<start+310:
 a=time.monotonic()
 b=time.process_time()
 known=0
 for i in range(30000):
  known+=i
 assert known==449985000
 completed=time.monotonic()
 samples.append([round(time.time(),6),round(a,6),round(completed-a,6),round(time.process_time()-b,6)])
 time.sleep(max(0,0.12-(completed-a)))
print("TIMING "+json.dumps(samples,separators=(',',':')))
"""
 code='python3 -Bu -c '+shlex.quote('exec('+repr(script)+')')
 g.rec['sample_start']=time.time()
 result=g.do(code,'timing.log',430)
 g.rec['sample_end']=time.time()
 samples=json.loads(next(l[7:]for l in result.splitlines()if l.startswith('TIMING [[')))
 a=[b[1]-a[1]for a,b in zip(samples,samples[1:])]
 g.rec.update(count=len(samples),max_gap=round(max(a),4),median=round(statistics.median(a),5),length=samples[-1][1]-samples[0][1],large_gaps=[[round(p[0],3),round(q[0],3),round(q[1]-p[1],4)]for p,q in zip(samples,samples[1:])if q[1]-p[1]>1],timing_sha256=sha(g.ev/'timing.log'))
 assert len(samples)>200 and g.rec['length']>299
 print(fw,g.rec['count'],g.rec['max_gap'],g.rec['large_gaps'][:8],flush=True)
 g.rec['ok']=True
finally:
 g.stop()
 save(g.ev/'manifest.json',g.rec)
assert g.rec['ok']and g.rec['powered_off']and g.rec['status']==0
