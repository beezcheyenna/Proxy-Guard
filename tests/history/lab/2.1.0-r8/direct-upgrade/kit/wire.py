# Archived x86_64 lab sources for a direct upgrade from 2.0.1-r2 to 2.1.0-r8.
# This sanitized copy has not been run. Use only a disposable, disconnected KVM lab.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')
if __name__ != '__main__':
    raise SystemExit('This historical entry point must not be imported.')
from pathlib import Path as _Path
if not all(_Path(p).is_file() for p in ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a prepared, disposable guest with no external network.')
import os,socket,sys,time,signal,select
from pathlib import Path as P
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
assert os.readlink('/proc/self/ns/net')!=os.readlink('/proc/1/ns/net')
root=P('/mnt/pg-evidence')
assert root.is_mount()
def sender():
 # Loopback test segment inside the disconnected guest. One new 4-flow round per tick.
 sockets=[]
 while True:
  start=time.monotonic()
  for fam,target in [(socket.AF_INET,'198.19.232.2'),(socket.AF_INET6,'2001:db8:232::2')]:
   for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
    s=socket.socket(fam,kind)
    s.setblocking(False)
    if kind==socket.SOCK_STREAM:s.connect_ex((target,19444))
    else:s.sendto(b'pg-direct',(target,19444))
    sockets.append(s)
  if len(sockets)>20:
   for s in sockets[:4]:s.close()
   del sockets[:4]
  time.sleep(max(0,.010-time.monotonic()+start))
def listen(which):
 import struct
 iface={'in':'hb-in-peer','out':'hb-out-peer'}[which]
 s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3))
 s.bind((iface,0));s.settimeout(.2)
 running=True
 def stop(*_):
  nonlocal running
  running=False
 signal.signal(signal.SIGTERM,stop)
 with (root/('wire-'+which+'.tsv')).open('w',buffering=1) as f:
  print('ready',flush=True)
  while running:
   try:b=s.recv(256)
   except socket.timeout:continue
   t=time.monotonic()
   if b[12:14]==b'\x08\x00' and b[30:34]==socket.inet_aton('198.19.232.2'):
    l=14+(b[14]&15)*4;fam=4;proto=b[23]
   elif b[12:14]==b'\x86\xdd' and b[38:54]==socket.inet_pton(socket.AF_INET6,'2001:db8:232::2'):
    l=54;fam=6;proto=b[20]
   else:continue
   if proto not in (6,17) or int.from_bytes(b[l+2:l+4],'big')!=19444:continue
   if proto==6 and b[l+13]&0x12!=2:continue
   print('%.6f'%t,str(fam)+('tcp' if proto==6 else 'udp'),int.from_bytes(b[l:l+2],'big'),sep='\t',file=f)
  print('socket_counts',struct.unpack('II',s.getsockopt(263,6,8)),flush=True)
if sys.argv[1]=='send': sender()
else: listen(sys.argv[1])
