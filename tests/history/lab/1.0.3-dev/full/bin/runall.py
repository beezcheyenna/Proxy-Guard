if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,subprocess as sp,time,json,collections,hashlib,shutil
root=P(os.environ['W']);assert P.cwd()==root
a=root/'artifacts'
fws=['ow24','im25','is24','ow25','im24','is25']
cases=['pwx','nkr','hpt','p2s','ocr','pwsr','p2x','nkt','hpr','pws','oct','pwxr']
jobs=[]
for kind in ('standard_install','upgrade','upgrade102'):
 for fw in fws:jobs.append([fw,kind])
for i,c in enumerate(cases):
 for j in range(6):
  fw=fws[(j+i)%6]
  if c not in ('ocr','oct'):jobs.append([fw,'client_pair',c])
  else:
   for mode in ('public','web'):jobs.append([fw,'client_guard',c,mode])
for fw in fws:jobs.insert(24,[fw,'active_uninstall','pwx'])
def valid(f):
 try:return json.loads(f.read_text()).get('ok')==True
 except Exception:return False
def store(file,x):
 tmp=file.with_suffix('.new');tmp.write_text(json.dumps(x,ensure_ascii=False,indent=1));tmp.replace(file)
entries=[dict(args=x,state='queued')for x in jobs]
store(a/'plan.json',jobs)
active={};extra=set()
def launch(job):
 cmd=job['args']
 log='logs/'+str(int(time.time()*1000))+'-'+'-'.join(cmd).replace('/','_')[:95]+'.log'
 script=job.get('script','case.py')
 with open(log,'wb')as f:
  child=sp.Popen(['python3','-B','-u','bin/'+script,*cmd],stdout=f,stderr=sp.STDOUT,stdin=sp.DEVNULL,start_new_session=True)
 active[child]=job
 job.update(state='running',log=log,pid=child.pid,start=time.time())
 print('start',cmd,flush=True)
while True:
 for child,j in list(active.items()):
  if child.poll() is None:continue
  j.update(state='pass' if child.returncode==0 else 'review',rc=child.returncode,end=time.time())
  print('end',j['state'],j['args'],flush=True)
  del active[child]
 for file in sorted(a.glob('extra-*.json')):
  if file.name in extra:continue
  z=json.loads(file.read_text())
  for job in reversed(z):
   if job.get('priority',True):entries.insert(0,job)
   else:entries.append(job)
   job['state']='queued'
  extra.add(file.name)
 pending=[j for j in entries if j['state']=='queued']
 store(a/'progress.json',dict(time=time.time(),counts=dict(collections.Counter(j['state']for j in entries)),jobs=entries))
 if not active and not pending:break
 ready=[j for j in pending if valid(root/'vm/prepared'/(j['args'][0]+'-probe.json'))]
 cap=int((a/'cap').read_text())
 if ready and len(active)<cap and os.getloadavg()[0]<32 and shutil.disk_usage(root).free>40*2**30 and int(open('/proc/meminfo').read().split('MemAvailable:')[1].split()[0])>8*1024**2:
  launch(ready[0]);time.sleep(1.5)
 else:time.sleep(4)
