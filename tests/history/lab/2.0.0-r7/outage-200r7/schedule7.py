if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from vmguard import *
import shutil,threading,collections,statistics,sys
assert P.cwd()==Q and json.loads(P('report/base-readback.json').read_text())['matching']>=5
def cpu():
 return [int(i)for i in P('/proc/stat').read_text().splitlines()[0].split()[1:9]]
def pressure(k):
 return float(P('/proc/pressure/'+k).read_text().split('avg10=')[1].split()[0])
def swap():return sum(int(i.split()[1])for i in P('/proc/vmstat').read_text().splitlines()if i.startswith('pswp'))
def stamp():return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
def readplan():
 groups={}
 for f in sorted(P('plans').glob('*.queue')):
  for line in f.read_text().splitlines():
   if not line.strip()or line.startswith('#'):continue
   code,capacity,kit,fw,cl,sc,*args=line.split()
   assert re.fullmatch(r'[a-zA-Z0-9_-]+',code)and code not in groups and int(capacity)in range(1,7)
   assert sc in ('house','houseweb','exitext','restart')and (Q/'scripts'/kit/'runner.py').exists()
   groups[code]=(int(capacity),1+int(sc.startswith('ui')or sc=='bootpair'),kit,[fw,cl,sc,*args])
 return groups
def summary(code,rc):
 runs=[]
 for p in P('runs').glob('*/case.json'):
  j=json.loads(p.read_text())
  if j['code']==code:runs.append((p,j))
 assert len(runs)==1
 p,j=runs[0];d=p.parent/j['fw']/'evidence';u=p.parent/'browser/evidence'
 def read(path):
  if path.is_file():return [json.loads(l)for l in path.read_text(errors='replace').splitlines()if l.endswith('}')]
  return []
 checks=read(d/'checks.jsonl');ui=read(u/'ui.jsonl')
 review=[k.get('key',k.get('id'))for k in checks+ui if k.get('result')in ('review','fail')]
 delay=max([z.get('gap',0)for name in ('delay','timing')for z in read(d/(name+'.jsonl'))]or[0])
 kernel=read(d/'kernel.jsonl');gap=max([k['t']-h['t']for h,k in zip(kernel,kernel[1:])]or[0])
 ok=j['result']=='executed'and rc==0
 data=dict(code=code,path=p.parent.name,rc=rc,executed=ok,seconds=round(time.time()-j['started']),review=review,delay=round(delay,3),gap=round(gap,3),checks=len(checks),ui=len(ui))
 note('concluded',**data)
 print(stamp(),code,'done'if ok else 'ERROR',data['seconds'],len(checks),len(ui),data['gap'],data['delay'],json.dumps(review,ensure_ascii=False)[:159],flush=True)
 return ok,delay,max(0,gap-1)
def process():
 active={};past=set(p.stem for p in P('logs/jobs').glob('*.log'));old=cpu();swp=swap();ready=time.monotonic();lastlaunch=0;lastinfo=0;good=ready;slow=0;limit=3;laststop=0;failed=0;start=ready
 while True:
  now=time.monotonic()
  for code,(pr,cap,n,fp)in list(active.items()):
   if pr.poll()!=None:
    fp.close();del active[code]
    try:ok,delay,gap=summary(code,pr.returncode)
    except Exception as exc:
     print(stamp(),'summary error',code,str(exc),flush=True);ok,delay,gap=False,0,0
    failed=0 if ok else failed+1
    if delay>.9 or gap>1.5 or not ok:
     slow=now+75;good=now;limit=max(2,limit-1)
    if failed>=3:
     note('review-required',code=code);P('plans/hold').write_text('3 consecutive runner errors '+code);failed=0
  if P('plans/hold').exists():
   if not active:break
   time.sleep(2);continue
  task=next(((k,v)for k,v in readplan().items()if k not in past),None)
  if not task and not active:break
  current=cpu();d=[x-y for x,y in zip(current,old)];old=current;total=sum(d)or 1
  load,io,steal=100*(1-(d[3]+d[4]+d[7])/total),100*d[4]/total,100*d[7]/total
  mem=int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])/2**20
  space=shutil.disk_usage(Q).free/2**30
  ps=pressure('cpu');ioavg=pressure('io');sm=swap();ds=sm-swp;swp=sm
  if load>67 or steal>2 or io>4 or ps>3 or ioavg>4 or mem<10 or ds>50:
   good=now
   if now>slow:limit=max(2,limit-1)
   slow=now+60
  elif now-good>50 and now>slow and limit<6 and load<46 and ps<1.5 and mem>13:
   good=now;limit+=1
  manual=int(P('plans/limit').read_text())if P('plans/limit').exists()else 6
  top=min([limit,manual]+[v[1]for v in active.values()])
  slots=sum(v[2]for v in active.values())
  if now-lastinfo>12:
   note('capacity',cap=top,used=slots,load=round(load,1),io=round(io,2),steal=round(steal,2),available=round(mem,2),cpu_psi=ps,io_psi=ioavg,disk=round(space,1),swap_delta=ds,pending=task[0]if task else None,active=list(active))
   lastinfo=now
  if task and now-lastlaunch>=6 and now>slow and mem>=11.5 and space>12 and load<56 and ps<2 and ioavg<3 and io<4 and steal<1.5:
   code,(cap,n,kit,args)=task; ceiling=min(top,cap)
   if max(slots,len(vmstate()))+n<=ceiling and mem-n*2.9>8:
    fp=(P('logs/jobs')/(code+'.log')).open('x')
    note('schedule',code=code,kit=kit,args=args,weight=n,ceiling=ceiling)
    pr=sp.Popen([sys.executable,'-Bu',str(Q/'scripts'/kit/'runner.py'),*args],stdin=sp.DEVNULL,stdout=fp,stderr=sp.STDOUT,env=dict(os.environ,GROUP7=code,CAP7=str(cap)))
    active[code]=(pr,cap,n,fp);past.add(code);lastlaunch=now
  time.sleep(2)
if __name__=='__main__':
 with P('logs/master.lock').open('a')as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  stop=threading.Event();th=threading.Thread(target=hostmeter,args=(stop,),daemon=True);th.start()
  try:process()
  finally:stop.set();th.join();note('dispatcher_end')

