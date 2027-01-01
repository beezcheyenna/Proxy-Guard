if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from svc7 import *
import math
paths=[inside/(k+'.jsonl'+s)for k in ('events','fast-events','checks','supervision-events','heartbeat-events','api-events','diagnostic-events')for s in ('.1','')]
def lines(f):
 if f.is_file():
  for line in f.read_bytes().splitlines():
   try:yield json.loads(line)
   except:yield None
def rotation():
 # Ask the actual installed journal to roll, then read both generations through RPC.
 assert inside.is_dir()and not pending.is_file()
 rc=execute('lua','/mnt/qa/guest/rotate.lua')
 check('rotate.native',rc,0)
 cut=[p.stat().st_size if p.is_file()else 0 for p in paths[:2]]
 check('rotate.two_files',min(cut)>0 and max(cut)<17*1024,True,str(cut))
 counts=[]
 for path in paths[:2]:
  rows=[r['message'] for r in lines(path) if r]
  counts.append([len(rows),rows[:1],rows[-1:]])
 seq=[r['message'] for path in paths[:2] for r in lines(path) if r]
 check('rotate.retained',seq==['rotation-%04d'%j for j in range(276-len(seq),276)] and len(seq)>140,True,str(counts))
 write('rotated7',records=counts,sizes=cut)
 verify('rotation',1)

def seed(label,n):
 # Deliberately mix old entries lacking monotonic time, equal keys and descending wall clocks.
 t=clock();counts=[]
 for j,f in enumerate(paths):
  with f.open('w')as stream:
   stream.write('{broken\n')
   for idx in range(n*j//14,n*(j+1)//14):
    row={'time':1760000000-(idx*19)%61,'event':'probe' if idx%5==0 else 'test','level':'debug'if idx%7==0 else 'info','message':'QA7-%05d'%idx}
    if idx%4!=0:row['recorded_uptime']=(idx*29)%131
    if idx<26 or idx>=n-52:
     group=idx if idx<26 else 25
     elapsed=0 if idx<26 else idx-n+53
     row['stage']='checking' if elapsed!=52 else 'normal'
     row['incident']={'id':'case-'+str(group),'elapsed':elapsed,'started_uptime':group,'causes':{'remote':True,'maintenance':True}}
     if elapsed==52:row['incident']['completed_uptime']=240
    stream.write(json.dumps(row,separators=(',',':'))+'\n')
  counts.append(f.stat().st_size)
 assert max(counts)<512*1024
 write('seed',sample=label,n=n,bytes=counts,seconds=clock()-t)
def expected():
 data=[x for f in paths for x in lines(f)]
 good=[x for x in data if x and all(k in x for k in ('level','message','event','time'))]
 past={}
 for x in good:
  e=x.get('incident',{})
  if 'id'in e:past.setdefault(e['id'],[]).append((x.get('stage'),e.get('elapsed')))
 def key(v):return ('recorded_uptime'in v,v.get('recorded_uptime',v['time']))
 def detail(a):return a['level']=='debug' or a['event']=='probe'
 seq=sorted(good,key=key)
 return [x['message']for x in seq if not detail(x)][-200:],[x['message']for x in seq if detail(x)][-100:],len(data)-len(good),past
def measure(label,i):
 t0=clock();cpu0=P('/proc/stat').read_text().splitlines()[0];rss={};sm=[];stop=threading.Event()
 def sample():
  while not stop.is_set():
   profile=[]
   for p in P('/proc').glob('[0-9]*/comm'):
    try:
     n=p.read_text().strip()
     if n not in ('lua','lua5.1','rpcd','uhttpd','proxy_guard','ubus'):
      if not n.startswith(('lua','proxy')):continue
     stat=(p.parent/'stat').read_text().rsplit(')',1)[1].split();rec=[int(p.parent.name),n,int(stat[11])+int(stat[12]),int(stat[21])*4]
     profile.append(rec);rss[n]=max(rss.get(n,0),rec[-1])
    except:continue
   sm.append([clock(),profile]);stop.wait(.018 if label=="small" else .10)
 thread=threading.Thread(target=sample,daemon=True);thread.start();start=clock()
 try:
  raw=run('ubus','-S','-t','25','call','proxy_guard','logs','{}',t=31)
  stopat=clock();cpu1=P('/proc/stat').read_text().splitlines()[0]
 finally:stop.set();thread.join(2)
 elapsed=stopat-start
 load=[int(y)-int(x)for x,y in zip(cpu0.split()[1:9],cpu1.split()[1:9])]
 util=round((1-(load[3]+load[4])/max(sum(load),1))*100,2)
 write('performance',label=label,attempt=i,ms=round(elapsed*1000,2),cpu_pct=util,jiffies=load,rss=rss,samples=sm,bytes=len(raw),start=t0)
 reply=json.loads(raw)
 if i==0:(O/('rpc-'+label+'.json')).write_text(raw+'\n')
 return reply
def verify(label,reps):
 e,d,bad,history=expected()
 if label!='rotation':(O/('expected-'+label+'.json')).write_text(json.dumps({'events':e,'details':d,'skipped':bad,'groups':history}))
 for i in range(reps):
  data=measure(label,i)
  events=data.get('entries')or[];details=data.get('details')or[];groups=data.get('incidents')or[]
  k=label+'.'+str(i)+'.'
  check(k+'events',[x.get('message')for x in events]==e,True,str([len(events),len(e)]))
  check(k+'details',[x.get('message')for x in details]==d,True,str([len(details),len(d)]))
  check(k+'damaged',data.get('skipped'),bad)
  check(k+'group-id',[x.get('id')for x in groups],list(history)[-20:])
  if label!='rotation'and groups:
   latest=groups[-1];last=latest.get('summary')or{}
   check(k+'group-steps',[(q.get('stage'),q.get('elapsed'))for q in latest.get('steps',[])]==history['case-25'][:40])
   check(k+'group-latest',[last.get('elapsed'),last.get('completed_uptime')],[52,240])
   check(k+'group-superseded',all(g['summary'].get('superseded')for g in groups[:-1]))
   check(k+'group-causes',last.get('causes'),{'remote':True,'maintenance':True})
  time.sleep(.28)
def stress():
 inside.mkdir(exist_ok=True)
 rotation()
 for label,n in [('below',1535),('exact',1536),('above',1537)]:seed(label,n);verify(label,1)
 label=sys.argv[-1]
 seed(label,154 if label=='small'else 36694)
 verify(label,4)
if __name__=='__main__':
 assert sys.argv[-1]in ('small','large')
 stop=threading.Event();th=threading.Thread(target=meter.sample,args=(stop,),daemon=True);th.start()
 try:event('start',wall=time.time());stress();event('finish',wall=time.time())
 finally:stop.set();th.join(3)

