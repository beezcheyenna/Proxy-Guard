if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import case as test
import os,sys,threading,time,shlex,hashlib,json,signal,traceback
from pathlib import Path as P
assert test.sha(test.O/'gnu17-set/SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
previous=test.perform
def sample(g,stop):
 proc=P('/proc',str(g.proc.pid));period=0.105
 with (g.ev/'host-scheduling.jsonl').open('x',buffering=1)as f:
  while not stop.is_set():
   now=time.monotonic_ns()
   row={}
   for task in (proc/'task').glob('[0-9]*'):
    try:
     typ=(task/'comm').read_text().strip()
     if typ.startswith('kvm-nx-lpage'):continue
     row[task.name]=[typ,*map(int,(task/'schedstat').read_text().split())]
    except FileNotFoundError:pass
   f.write(json.dumps([now,time.time_ns(),row])+'\n')
   stop.wait(period)
def measure(g,name,combo,mode):
 assert g.fw=='is24' and name=='client_guard' and combo=='nkr' and mode=='public'
 assert g.args[g.args.index('-smp')+1]=='2' and g.args[g.args.index('-m')+1]=='1280'
 stop=threading.Event();t=threading.Thread(target=sample,args=(g,stop),daemon=True)
 g.rec['trial_host_mask']=sorted(os.sched_getaffinity(g.proc.pid))
 g.rec['guard_sha256']=test.sha(P('src/tests/native_client_guard.py'))
 t.start()
 recorder='while :;do read t idle </proc/uptime; read -r cpu </proc/stat; read a b c d </proc/loadavg; while read k v u;do [ "$k" = MemAvailable: ] && break; done </proc/meminfo; echo "$t $idle $a $d $v $cpu"; sleep 0.25; done'
 try:
  cmd='sh -c '+shlex.quote(recorder)+' >/tmp/low-guest-samples.log 2>/tmp/low-guest-errors.log </dev/null & echo $! >/tmp/low-metrics.pid; cat /proc/uptime'
  a=time.monotonic_ns()
  g.do(cmd,'time-start.log')
  g.rec['sample_start']=[a,time.monotonic_ns()]
  previous(g,name,combo,mode)
 finally:
  try:
   a=time.monotonic_ns()
   g.do('cat /proc/uptime; kill "$(cat /tmp/low-metrics.pid)" 2>/dev/null || :; cp /tmp/low-guest-*.log /mnt/pg-evidence/; head -5 /proc/meminfo;cat /proc/swaps','time-end.log')
   g.rec['sample_end']=[a,time.monotonic_ns()]
  finally:stop.set();t.join(3)
test.perform=measure
g=test.execute('is24','client_guard','nkr','public')
sys.exit(0 if g.rec['ok'] else 1)
