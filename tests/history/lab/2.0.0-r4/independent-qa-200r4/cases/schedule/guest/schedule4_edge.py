"""Observe the two UTC+8 schedule transitions on both address families.
All datagrams have independent tags and are collected by the lab WAN.
"""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from wire import D, O, clock, write, target
import sys,time,socket,select
assert O.is_mount() and D.is_dir()
begin,end=map(int,sys.argv[1:])
assert end-begin==52
def datagrams():
 sockets={}
 for version in ('4','6'):
  ip,family=target(version)
  sock=socket.socket(family,socket.SOCK_DGRAM)
  sock.bind(('10.77.0.2' if version=='4' else 'fd77:88::2',0))
  sock.connect((ip,23456));sock.setblocking(False)
  sockets[sock]=version
 before=clock()
 next_t=clock();seq=0;finish=None
 while clock()<before+380:
  if finish is None and (D/'stop').exists():finish=clock()+1.7
  if finish is not None and clock()>=finish:break
  if finish is None and clock()>=next_t:
   seq+=1
   for sock,v in sockets.items():
    tag='QA2-sclock-'+v+'-'+str(seq)
    at=clock();wall=time.time()
    try:
     size=sock.send(tag.encode('ascii'))
     write('schedule-send',tag=tag,start=at,wall=wall,version=v,size=size)
    except OSError as err:write('schedule-send',tag=tag,start=at,wall=wall,version=v,error=str(err))
   window=min(abs(wall-begin),abs(wall-end))<4
   next_t=clock()+(.04 if window else .4)
  for sock in select.select(list(sockets),[],[],max(.0005,next_t-clock()) if finish is None else .1)[0]:
   try:
    tag=sock.recv(128).decode('ascii')
    write('schedule-echo',tag=tag,wall=time.time(),version=sockets[sock])
   except OSError as err:write('schedule-socket-error',error=str(err))
 for sock in sockets:sock.close()
if __name__=='__main__':datagrams()

