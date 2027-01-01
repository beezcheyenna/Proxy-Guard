"""One bounded delay on the live periodic verifier inside the disposable guest."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,signal,select,json,time,traceback
from pathlib import Path as P
from wire import clock,write,O,D,group
assert O.is_mount() and P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
assert (D/'fixed').exists() and (D/'stop').exists() and (O/'after-sessions.nft').is_file()
root=P('/var/run/proxy-guard')
def log(step,**kw):write('slow-inject',step=step,**kw)
def stream():
 assert P('/sys/class/net/lqa1').exists()
 k=0;deadline=clock()+165
 while clock()<deadline and not(D/'slow-done').exists():
  k+=1;now=clock()
  write('slow-sent',n=k,start=now,probes=group('slow'+str(k)))
  time.sleep(max(.04,.54-clock()+now))
def locks():
 ids={}
 for name,key in [('/var/run/fw4.lock','fw4'),('/var/lock/proxy-guard-split.lock','split')]:
  st=os.stat(name)
  ids[(os.major(st.st_dev),os.minor(st.st_dev),st.st_ino)]=key
 result={}
 for line in P('/proc/locks').read_text().splitlines():
  f=line.split()
  if len(f)<8 or f[1:3]!=['FLOCK','ADVISORY'] or f[3]not in ('READ','WRITE') or not f[4].isdigit():continue
  a,b,c=f[5].split(':')
  kind=ids.get((int(a,16),int(b,16),int(c)))
  if kind:result.setdefault(int(f[4]),{})[kind]=[f[3],line]
 return result
def actor(pid):
 p=P('/proc')/str(pid)
 try:
  stat=(p/'stat').read_text().rsplit(')',1)[1].split()
  argv=(p/'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
  if len(argv)!=3 or argv[0]not in (b'ucode',b'/usr/bin/ucode') or argv[1:]!=[b'/usr/lib/proxy-guard/passwall-path-sync.uc',b'requested']:return None
  if not (p/'exe').samefile('/usr/bin/ucode'):return None
  return stat[19],stat[0]
 except (OSError,IndexError):return None
def ticket():
 try:
  lines=(root/'pw-full-request').read_text().splitlines()
  if len(lines)!=7 or not lines[-1].isdigit():return
  old=json.loads((root/'pw-decision.json').read_text())
  if not old.get('closed') and lines==[str(old.get(k,'')) for k in ('epoch','family','control','identity','change','scope_change','updated')]:return lines
 except (OSError,ValueError):return
def guard(fd,pid,born,reader,ready):
 os.setsid()
 os.write(ready,b'R');os.close(ready)
 if not select.select([reader],[],[],9)[0]or os.read(reader,1)!=b'S':return
 done=select.select([reader],[],[],8.4)[0]and os.read(reader,1)==b'C'
 if done:return
 # Separate session, inherited pidfd: a reused PID is never signalled.
 pair=actor(pid)
 if pair and pair[0]==born and pair[1]=='T':
  try:
   signal.pidfd_send_signal(fd,signal.SIGCONT)
   log('guardian-resume',pid=pid,born=born)
  except ProcessLookupError:pass
def same(pid,born):
 s=actor(pid)
 return s and s[0]==born and s[1]not in ('T','t','X','Z')
def both(row):
 return row.get('split',[None])[0]=='WRITE' and row.get('fw4',[None])[0] in ('READ','WRITE')
def delay(fd,pid,born,expected,limit):
 r,w=os.pipe();rr,rw=os.pipe()
 backup=os.fork()
 if backup==0:
  os.close(w);os.close(rr)
  try:guard(fd,pid,born,r,rw)
  finally:os._exit(0)
 os.close(r);os.close(rw)
 armed=False;injected=False;mode=None
 try:
  if not select.select([rr],[],[],1)[0] or os.read(rr,1)!=b'R':return False
  log('guardian-ready',pid=pid,born=born,guardian=backup)
  while clock()<limit and same(pid,born):
   lk=locks().get(pid,{})
   if not both(lk):
    if 'split'not in lk:break
    time.sleep(.004);continue
   if ticket()!=expected or not same(pid,born):break
   now=clock();check=locks().get(pid,{})
   if not both(check) or check['fw4'][0]!=lk['fw4'][0] or not same(pid,born):break
   mode=check['fw4'][0]
   os.write(w,b'S');armed=True
   sent=clock()
   try:signal.pidfd_send_signal(fd,signal.SIGSTOP)
   except ProcessLookupError:break
   log('stop-sent',pid=pid,born=born,mode=mode,before=check,stamp=sent,check_started=now)
   while clock()-sent<.12:
    if actor(pid)==(born,'T'):break
    time.sleep(.002)
   held=locks().get(pid,{})
   if actor(pid)!=(born,'T') or not both(held)or held['fw4'][0]!=mode:
    log('missed-hold',pid=pid,observed=held)
    break
   injected=True
   log('paused',pid=pid,mode=mode,held=held)
   while clock()-sent<7:
    time.sleep(min(.4,max(.001,7-(clock()-sent))))
    cur=locks().get(pid,{})
    if actor(pid)!=(born,'T') or not both(cur)or cur['fw4'][0]!=mode:
     log('hold-ended-early',pid=pid,held=cur);injected=False;break
   break
 finally:
  try:
   if armed:
    resumed=clock()
    try:
     signal.pidfd_send_signal(fd,signal.SIGCONT)
    except ProcessLookupError:pass
    os.write(w,b'C')
    log('resume-sent',pid=pid,mode=mode,stamp=resumed)
  finally:
   os.close(w);os.close(rr);os.waitpid(backup,0)
 return injected
def observe():
 assert P('/sys/class/net/br-lan').exists() and P('/sys/class/net/wqa').exists()
 if not hasattr(os,'pidfd_open') or not hasattr(signal,'pidfd_send_signal'):
  log('skipped',reason='pidfd unavailable');return False
 end=clock()+103
 log('armed',limit=end)
 while clock()<end:
  req=ticket()
  if not req:time.sleep(.04);continue
  log('periodic-request',last_updated=req[-1])
  while clock()<end and ticket()==req:
   for pid,row in locks().items():
    if row.get('split',[None])[0]!='WRITE':continue
    initial=actor(pid)
    if initial is None or not same(pid,initial[0]):continue
    fd=os.pidfd_open(pid)
    try:
     if not same(pid,initial[0]):return False
     log('split-holder',pid=pid,born=initial[0],holder=row)
     ok=delay(fd,pid,initial[0],req,min(end,clock()+5))
     for _ in range(100):
      now=locks().get(pid,{})
      if not now:
       log('lock-release-observed',pid=pid,actor=actor(pid))
       break
      time.sleep(.05)
     else:log('lock-release-uncertain',pid=pid)
     return ok
    finally:os.close(fd)
   time.sleep(.012)
  return False
 return False
if __name__=='__main__':
 if sys.argv[1:]==['stream']:stream()
 elif sys.argv[1:]==['observe']:
  injected=False
  try:injected=observe()
  except Exception as e:log('error',kind=type(e).__name__,trace=traceback.format_exc()[-260:])
  finally:log('outcome',verified_pause=injected)
 else:raise ValueError('guest action')
