if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import time,os,sys,json,shutil
root=P(os.environ['W'])
assert root==P.cwd()
def txt(p):return P(p).read_text()
def state(p,ks):
 return [int(p.split(k+':')[1].split()[0])for k in ks]
def pressure(k):return int(txt('/proc/pressure/'+k).splitlines()[0].split('total=')[1])
begin=last=sample=time.monotonic()
gap=0.0
for i in range(int(sys.argv[1])*4):
 start=time.monotonic()
 gap=max(gap,start-last);last=start
 if i%4==0:
  cpu=list(map(int,txt('/proc/stat').splitlines()[0].split()[1:9]))
  mem=state(txt('/proc/meminfo'),['MemAvailable','SwapFree','AnonPages','Dirty'])
  memnode=[state(txt('/sys/devices/system/node/node'+str(x)+'/meminfo'),['AnonPages','FilePages','MemFree'])for x in (0,1)]
  wait=[pressure(x) for x in ('cpu','memory','io')]
  swap=[int(s.split()[1])for s in txt('/proc/vmstat').splitlines() if s.startswith(('pswpin ','pswpout ','compact_stall ','allocstall_normal '))]
  q=[]
  for entry in P('/proc').glob('[0-9]*/comm'):
   try:
    if 'qemu-system' not in entry.read_text():continue
    q.append(int((entry.parent/'statm').read_text().split()[1])*4)
   except (OSError,IndexError):continue
  print(json.dumps(dict(utc=time.time(),age=round(start-begin,3),sample_interval=round(start-sample,4),max_gap=round(gap,4),cpu=cpu,mem=mem,numa=memnode,stall=wait,swap=swap,guests=len(q),rss=sum(q),free=shutil.disk_usage('.').free)),flush=True)
  gap=0.0;sample=start
 time.sleep(max(.005,.25+start-time.monotonic()))
