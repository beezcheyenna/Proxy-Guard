if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from svc7 import *
def ident(pid):
 root=P('/proc')/str(pid);watch=[];ns=[]
 for fd in (root/'fd').glob('*'):
  try:
   if 'inotify' not in os.readlink(fd):continue
   ns.append(fd.name)
   for line in clean(root/'fdinfo'/fd.name).splitlines():
    if not line.startswith('inotify '):continue
    for pair in line.split():
     if pair.startswith('ino:'):watch.append(int(pair[4:],16))
  except (OSError,ValueError):pass
 return {'fd':ns,'dirs':watch}
import re
def timer(pid,what=''):
 root=P('/proc')/str(pid)
 for fd in (root/'fd').glob('*'):
  try:
   if 'timerfd'not in os.readlink(fd):continue
   t=clock();row=clean(root/'fdinfo'/fd.name)
   m=re.search(r'it_value:\s*\(\s*(\d+),\s*(\d+)\s*\)',row)
   if m:
    remain=int(m[1])+int(m[2])/1e9
    return [round(t+remain,4),round(remain,4)]
   if what:write('timers',label=what,row=row)
  except Exception:pass
 return [0,0]
def ioid(pid):
 line=clean(P('/proc')/str(pid)/'io');nums={l.split(':')[0]:int(l.split(':')[1].strip())for l in line.splitlines()if ':'in l}
 st=clean(P('/proc')/str(pid)/'stat','')
 s=st.rsplit(')',1)[-1].split()
 return [nums.get('syscr'),nums.get('syscw'),int(s[11])+int(s[12])if len(s)>14 else -1]+timer(pid,'main')+[next((int(l.split()[-1])for l in clean(P('/proc')/str(pid)/'status').splitlines()if l.startswith('voluntary_ctxt_switches')),0)]
def swapdir(label):
 fresh=inside.parent/('qa-new-'+label);retired=inside.parent/('qa-old-'+label)
 # Work in the guest's tmpfs only. All service files are preserved.
 def copy(src,dst):
  try:return shutil.copy2(src,dst)
  except (OSError,FileNotFoundError):return None
 shutil.copytree(inside,fresh,symlinks=True,copy_function=copy)
 assert fresh.is_dir()and fresh.parent.resolve()==P('/var/run').resolve()
 old=inside.stat().st_ino;inside.rename(retired)
 try:fresh.rename(inside)
 except:
  if not inside.exists():retired.rename(inside)
  else:raise
 write('rebind',step='replace-directory',label=label,old=old,new=inside.stat().st_ino)
 return old
def specimen():
 assert not pending.exists()
 execute(helper,'stop');time.sleep(.6)
 # Avoid concurrent setup inspection during a controlled file disappearance.
 if 'instance1'not in proc('proxy-guard'):execute(main,'start')
 assert wait(lambda:'instance1'in proc('proxy-guard'),12)
 time.sleep(1.2)
 initial=snap('baseline');m=initial['instance1']
 def inspect(label):
  now=proc('proxy-guard');w={k:ident(pid)for k,pid in now.items()};ino=inside.stat().st_ino;ci=cfg.parent.stat().st_ino
  write('rebind',step=label,procs=now,status=w,rt=ino,cfg=ci,io=ioid(m),wall=time.time())
  return w
 startset=inspect('watch-original')
 check('watch.initial.main',bool(startset['instance1']['fd']))
 original=cfg.read_bytes()
 def burst(name,mode):
  begin=ioid(m);now=clock()
  if mode=='replace':
   tmp=cfg.parent/'.pg-qa-file';shutil.copy2(cfg,tmp);tmp.replace(cfg)
  if mode=='delete':
   backup=cfg.parent/'.pg-qa-restore';cfg.rename(backup)
   try:time.sleep(.32)
   finally:backup.rename(cfg)
  if mode=='change':
   with cfg.open('ab')as f:f.write(b'\n')
  if mode=='restore':cfg.write_bytes(original)
  if mode=='runtime':
   active=inside/'fast-poll';existed=active.exists()
   if not existed:active.touch()
   else:os.utime(active,None)
  samples=[]
  while clock()-now<3:
   curr=ioid(m);samples.append([clock()-now,*curr])
   if curr[4]>.45 and curr[3]>begin[3]+.25 or (curr[3]==0 and curr[5]-begin[5]>=2):break
   time.sleep(.06)
  write('rebind',step=name,operation=mode,initial=begin,elapsed=clock()-now,history=samples,watch=ident(m))
  if mode=='runtime'and not existed:active.unlink(missing_ok=True)
  check(name,clock()-now<2.75,True,str([begin,curr]));time.sleep(1.4)
 burst('file.atomic','replace');burst('file.delete-return','delete')
 try:
  burst('file.write','change');burst('file.restore','restore')
 finally:
  if cfg.read_bytes()!=original:cfg.write_bytes(original)
 def bound():
  w=ident(m)
  return bool(w['fd'])and(not w['dirs']or {inside.stat().st_ino,cfg.parent.stat().st_ino}.issubset(w['dirs']))
 for k in range(3):
  old=swapdir('swap'+str(k));time.sleep(1.7)
  check('directory.rebind.'+str(k),wait(bound,8))
  inspect('after-swap'+str(k));burst('runtime.after-reset.'+str(k),'runtime')
  time.sleep(.6)
 burst('config.after-rebind','replace')
 limit=P('/proc/sys/fs/inotify/max_user_instances')
 if limit.is_file()and os.access(limit,os.W_OK):
  was=limit.read_text().strip()
  try:
   limit.write_text('0\n')
   swapdir('fallback')
   unbound=wait(lambda:not ident(m)['fd'],4)
   inspect('watch-unavailable');check('fallback.unavailable',unbound)
   time.sleep(1.1)
   t0=clock();last=ioid(m);series=[];changes=[]
   while clock()-t0<13.8:
    now=ioid(m)
    if (now[3]>last[3]+1 and now[4]>=3.5) or (now[3]==0 and now[5]>last[5]):
     if not changes or clock()-changes[-1]>1:changes.append(clock())
     series.append([clock()-t0,now])
    last=now;time.sleep(.14)
   write('rebind',step='polling',baseline=t0,samples=series,events=changes,watch=ident(m))
   check('fallback.activity',len(changes)>=2,True,str([round(x-t0,3)for x in changes]))
  except OSError as ex:check('fallback.setup',False,True,str(ex))
  finally:
   if limit.read_text().strip()!=was:limit.write_text(was+'\n')
  check('fallback.return',wait(bound,15));time.sleep(.4)
  inspect('watch-restored');burst('config.after-fallback','replace')
 else:check('fallback.available',False)
 check('watch.original-config',cfg.read_bytes()==original)
 close=snap('final');check('watch.same-worker',m==close.get('instance1'))
 inspect('complete')
 execute(helper,'start')
if __name__=='__main__':
 assert P('/etc/pgvm-fixture').exists()and P('/.proxy-guard-test-root').exists()and not run('ip','route','show','default')
 stop=threading.Event();th=threading.Thread(target=meter.sample,args=(stop,),daemon=True);th.start()
 try:event('start',wall=time.time());specimen();event('end',wall=time.time())
 finally:
  stop.set();th.join(4)
  (O/'pg.log').write_text(run('logread','-e','proxy.guard|procd',strict=False)[-10500:])

