if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from vmguard import *
import threading,concurrent.futures as cf
os.chdir(Q)
def do(v,case,kit,task):
 pid=case+'-'+v
 logfile=Q/'logs'/(pid+'.log')
 with logfile.open('x')as f:
  before=time.time()
  cmd=[sys.executable,'-Bu',str(Q/'scripts'/kit/'runner.py'),*task]
  proc=sp.run(cmd,stdout=f,stderr=sp.STDOUT,env=dict(os.environ,PAIR46=pid,BUILD46=v))
  ret=proc.returncode
  matches=[]
  for p in (Q/'runs').glob('*/case.json'):
   j=json.loads(p.read_text())
   if j.get('pair')==pid:matches.append(j)
  ok=len(matches)==1 and matches[0].get('result')=='executed'and ret==0
  note('concluded',code=pid,rc=ret,ok=ok)
  print(time.strftime('%FT%TZ',time.gmtime()),pid,'ok'if ok else 'incomplete',round(time.time()-before),flush=True)
  return ok
def runplan(fname):
 tasks=(Q/'plans'/fname).read_text().splitlines()
 for j,line in enumerate(tasks):
  if not line or line.startswith('#'):continue
  case,kit,*task=line.split()
  assert re.fullmatch('[a-zA-Z0-9_-]+',case)and(Q/'scripts'/kit/'runner.py').exists()
  order=['r4','r6']if j%2==0 else['r6','r4']
  vs=[v for v in order if not (Q/'logs'/(case+'-'+v+'.log')).exists()]
  if not vs:continue
  waitbelow(1)
  if (Q/'plans/hold').exists():return
  note('plan',case=case,kit=kit,task=task)
  if task[2].startswith('ui')or task[2]=='bootpair':
   good=[]
   for v in vs:
    waitbelow(1);good.append(do(v,case,kit,task))
  else:
   with cf.ThreadPoolExecutor(max_workers=2)as pool:good=list(pool.map(lambda v:do(v,case,kit,task),vs))
  waitbelow(1)
  if not any(good):
   print('inspect failed group',case,flush=True)
   sys.exit(3)
if __name__=='__main__':
 with (Q/'logs/master.lock').open('a')as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  assert json.loads((Q/'report/base-readback.json').read_text())['matching']==130
  stop=threading.Event()
  th=threading.Thread(target=hostmeter,args=(stop,),daemon=True);th.start()
  try:
   for n in sys.argv[1:]:runplan(n)
  finally:
   stop.set();th.join();note('dispatcher_end')

