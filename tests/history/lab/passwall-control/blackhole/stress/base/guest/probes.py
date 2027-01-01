if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from wire import *
import select
def timed(v,addr,port,key):
 n=0
 while clock()<end and not done.exists():
  now=clock();n+=1;tag='QA2-'+key+'-'+str(n)
  packet=tag.encode()+b'\n'
  rec=dict(tag=tag,t0=now,wall=time.time(),ok=False)
  try:
   if not 's' in locals() or s.fileno()<0:
    s=S.socket(S.AF_INET if v=='4' else S.AF_INET6,S.SOCK_STREAM)
    s.settimeout(1.35);s.connect((addr,port));s.settimeout(.85)
    rec['opened']=clock()
   rec['send']=clock()
   s.sendall(packet);rec['wrote']=clock()
   response=exact(s,len(packet));rec['reply']=clock()
   rec['ok']=response==packet
   rec['rtx']=struct.unpack_from('=I',s.getsockopt(S.IPPROTO_TCP,11,128),100)[0]
  except (OSError,EOFError)as ex:
   rec.update(error=type(ex).__name__,until=clock())
   s.close()
  write(key,**rec);time.sleep(.02)
def train():
 # Unconnected UDP sockets, new source port per probe, one-way and returned samples keyed by a unique name.
 pending={}; seq=0; tick=clock()
 while (clock()<end and not done.exists()) or pending:
  now=clock()
  if now>=tick and now<end and not done.exists():
   seq+=1;tick=now+.042
   for v in ['4','6']:
    addr,fam=target(v)
    s=S.socket(fam,S.SOCK_DGRAM);s.setblocking(False)
    tag=f'QA2-beacon-{seq}-{v}udp'
    r=dict(tag=tag,v=v,t0=clock(),wall=time.time(),ok=False)
    try:s.sendto(tag.encode(),(addr,23456))
    except OSError as exc:r['err']=type(exc).__name__
    pending[s]=r
  ready=select.select(list(pending),[],[],.012)[0]
  for s,r in list(pending.items()):
   if s in ready:
    try:
     msg=s.recv(130)
     r['ok']=msg==r['tag'].encode();r['reply']=clock()
    except OSError as exc:r['err']=type(exc).__name__
   elif clock()-r['t0']<1.35:continue
   write('beacon',**r);s.close();del pending[s]
def cadence():
 deadline=clock()
 while clock()<end and not done.exists():
  t=clock()
  if t-deadline>.045:write('lan-gap',late=t-deadline,wall=time.time())
  deadline=t+.02;time.sleep(.02)
if __name__=='__main__':
 end=clock()+float(sys.argv[1]);done=D/'end-watch'
 loop(cadence)
 for v in ['4','6']:loop(timed,v,target(v)[0],8443,'tcp'+v)
 (D/'started-watch').touch()
 train()
