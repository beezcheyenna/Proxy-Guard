if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import fcntl,json,time,os,subprocess as sp,shutil
assert P.cwd().name=='2.0.0-r10'
lock=P('net/dispatch.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
def state():
 for p in P('runs').glob('*/case.json'):
  d=json.loads(p.read_text())
  if d.get('code','').startswith('net-'):yield d['code'][4:],d
def load_ok():
 avmem=int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])/2**20
 return avmem>11 and os.getloadavg()[0]<20 and shutil.disk_usage('.').free>12*2**30
procs={}
while True:
 current=dict(state())
 alive={k:1+(v['scenario']=='bootpair') for k,v in current.items() if v['result']=='in-progress'}
 for k,(cp,weight) in procs.items():
  if cp.poll() is None:alive[k]=weight
  else:assert k in current,k
 slots=2-sum(alive.values())
 assert 0<=slots<=2
 if P('net/hold').exists():break
 queue=[l.split() for l in P('net/commands').read_text().splitlines() if l and not l.startswith('#') and l.split()[0] not in current and l.split()[0] not in procs]
 if not queue and not alive:break
 if queue and slots and load_ok():
  task=queue[0];weight=1+(task[3]=='bootpair')
  if slots>=weight:
   print('launch',time.asctime(),task,flush=True)
   procs[task[0]]=sp.Popen(['bash','net/run.sh',*task],stdin=sp.DEVNULL),weight
 time.sleep(2)
for k,(p,w) in procs.items():print(k,p.wait())
