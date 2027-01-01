if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,os,sys,time,threading,socket,socketserver,struct,subprocess
root=P(os.environ['W'])/os.environ.get('PG_UDP_LAB','net-v17')
sys.path.insert(0,str(root/'tests'))
from net_loopback import PRELUDE
so=root/'package/src/proxy_guard_native.so'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
class Relay(socketserver.BaseRequestHandler):
 def readn(self,n):
  x=self.request.recv(n,socket.MSG_WAITALL)
  assert len(x)==n
  return x
 def handle(self):
  s=self.server;self.request.settimeout(3)
  assert self.readn(3)==b'\x05\x01\x00'
  s.n+=1
  n=s.n
  if n==2:
   s.lat.append(('retry',time.monotonic()))
   if s.second=='delayed-greeting':time.sleep(.85);return
   if s.second=='closed':return
  self.request.sendall(b'\x05\x00')
  assert self.readn(10)==b'\x05\x03\x00\x01'+bytes(6)
  if n==2 and s.second=='delayed-port':
   self.request.sendall(b'\x05\x00\x00\x01'+bytes(4));time.sleep(.8);return
  with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
   u.bind(('127.0.0.1',0));u.settimeout(1.6)
   self.request.sendall(b'\x05\x00\x00\x01'+bytes(4)+struct.pack('!H',u.getsockname()[1]))
   q,peer=u.recvfrom(512);s.lat.append(('q'+str(n),time.monotonic()))
   if n==2 or s.delay==0:self.request.recv(1);return
   time.sleep(s.delay)
   ans=bytearray(q);ans[12:14]=b'\x81\x80'
   if s.bad:ans[10]^=1
   u.sendto(ans,peer);s.lat.append(('a',time.monotonic()))
   self.request.recv(1)
def run(second,delay=.65,bad=False):
 with socketserver.ThreadingTCPServer(('127.0.0.1',0),Relay)as s:
  s.n=0;s.second=second;s.delay=delay;s.bad=bad;s.lat=[]
  t=threading.Thread(target=s.serve_forever,kwargs={'poll_interval':.01});t.start()
  try:
   cmd=PRELUDE+"""local r,d=n.udp_probe(c)
print(tostring(r.ok),r.code,r.attempts,d.associations,r.milliseconds,tostring(r.timed_out or false))"""
   env=dict(os.environ,LUA_PATH=str(root/'package/root/usr/lib/?.lua')+';;',LUA_CPATH=str(so.parent/'?.so')+';;',TEST_PORT=str(s.server_address[1]))
   out=subprocess.check_output([os.getenv('LUA','lua5.1'),'-'],input=cmd,env=env,text=True,timeout=6).strip().split()
  finally:s.shutdown();t.join()
 ts=dict(s.lat);times={k:round((v-ts['q1'])*1000,2)for k,v in ts.items()}
 r=dict(second=second,first_delay=delay,bad_id=bad,ok=out[0]=='true',stage=out[1],sent=int(out[2]),associations=int(out[3]),ms=int(out[4]),timeout=out[5]=='true',times_ms=times)
 print(json.dumps(r),flush=True)
 return r
items=[run(x)for x in ['normal','delayed-greeting','delayed-port','closed']]
items.extend([run('delayed-greeting',.65,True),run('delayed-port',0),run('delayed-greeting',1.12),run('normal',.03)])
with open(sys.argv[1],'x') as f:json.dump(dict(target_sha256=sha(so),source_sha256=sha(so.parent/'net-udp.c'),test_sha256=sha(P(__file__)),cases=items),f,indent=2)
