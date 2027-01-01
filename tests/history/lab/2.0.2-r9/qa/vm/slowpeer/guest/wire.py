"""Independent traffic generator and private DNS/HTTP services, run only in disposable VM netns."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,time,struct,json,socket as S,ssl,threading,sys,http.server,socketserver,concurrent.futures as cf
from pathlib import Path
assert Path('/etc/pgvm-fixture').exists() and Path('/.proxy-guard-test-root').exists()
D=Path('/tmp/qa-net');O=Path('/mnt/out')
clock=time.monotonic
def write(series,**row):
 with (O/(series+'.jsonl')).open('a')as f:print(json.dumps(dict(t=clock(),**row),separators=(',',':')),file=f)
def mode():
 try:return (D/'condition').read_text().strip()
 except OSError:return ''
def loop(f,*args):threading.Thread(target=f,args=args,daemon=True).start()
def exact(sock,n):
 parts=b''
 while len(parts)<n:
  block=sock.recv(n-len(parts))
  if not block:raise EOFError
  parts+=block
 return parts
def dns(raw):
 q=12
 while raw[q]:
  n=raw[q];q+=1+n
  if q>=len(raw):raise ValueError
 pos=12;parts=[]
 while pos<q:
  n=raw[pos];parts.append(raw[pos+1:pos+1+n].decode('ascii','replace'));pos+=n+1
 host='.'.join(parts).lower()
 kind=struct.unpack('!H',raw[q+1:q+3])[0]
 value=None
 if kind==1:value=S.inet_aton('9.9.9.20' if host.startswith('echo') else '9.9.9.9')
 if kind==28 and host.startswith('echo'):value=S.inet_pton(S.AF_INET6,'2001:4860:99::20')
 if kind==1 and host.endswith(('.zone.example.net','.qa-lab.googlevideo.com')):
  addr='9.9.10.'+str(11 if (D/'fixed').is_file()else 11+int(host.split('.')[0][1:])%(100 if (D/'dyn').is_file()else 12))
  value=S.inet_aton(addr)
  write('dns-activity',host=host,address=addr)
 answer=struct.pack('!HHHIH',0xc00c,kind,1,2,len(value))+value if value else b''
 return raw[:2]+struct.pack('!HHHHH',0x8180,1,int(bool(value)),0,0)+raw[12:q+5]+answer
def dns_tcp(s):
 with s:
  s.settimeout(15)
  try:
   while True:
    n=struct.unpack('!H',exact(s,2))[0];r=exact(s,n)
    if n<17:continue
    if mode()=='dns-off':continue
    a=dns(r);s.sendall(struct.pack('!H',len(a))+a)
  except (OSError,EOFError,ValueError,IndexError,struct.error):pass
def receipt(src,tag,protocol):
 if not tag.startswith(b'QA2-'):return
 write('arrivals',source=src,tag=tag.decode('ascii','replace')[:80],protocol=protocol)
def stream(s,a):
 with s:
  s.settimeout(90)
  try:
   data=b''
   while True:
    part=s.recv(512)
    if not part:return
    data+=part
    while b'\n' in data:
     tag,data=data.split(b'\n',1);at=clock();receipt(a,tag,'tcp');sent=clock();s.sendall(tag+b'\n');write('reflected',tag=tag.decode(errors='replace'),at=at,send=sent)
  except OSError:pass
def serve(s,tcp,isdns):
 while True:
  if tcp:
   c,a=s.accept()
   if isdns:loop(dns_tcp,c)
   else:loop(stream,c,a[0])
  else:
   raw,a=s.recvfrom(4096)
   if isdns:
    if b'\x03udp\x04test' in raw:
     write('udp-check',source=a[0],flag=mode())
     if mode()=='udp-off':continue
    if mode()=='dns-off':continue
    try:out=dns(raw)
    except (ValueError,IndexError,struct.error):continue
   else:receipt(a[0],raw,'udp');out=raw
   s.sendto(out,a)
marklock=threading.Lock()
class HTTPS(http.server.BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def do_GET(self):
  host=self.headers.get('Host','').split(':')[0];flag=mode()
  code=200;body=b'9.9.9.9\n'
  if host=='hb.pghb.app':body='ネットは広大だわ'.encode()
  elif self.path.startswith(('/generate_204','/health')) or host=='connectivity-check.ubuntu.com':code,body=204,b''
  elif self.path.startswith('/cdn-cgi'):body=b'ip=9.9.9.9\ncolo=XYZ\n'
  if flag=='wrong-exit' and body==b'9.9.9.9\n':body=b'9.9.9.17\n'
  if flag=='fail' or flag=='partial' and host in ['one.test','www.gstatic.com']:code,body=503,b'temporarily unavailable'
  delay=0
  if host=='hb.pghb.app'and flag in ('once','twice','timeout-once','timeout-twice'):
   with marklock:
    p=D/'count';n=int(p.read_text()if p.is_file()else '0')+1;p.write_text(str(n))
   if n<=(1 if flag.endswith('once')else 2):
    if flag.startswith('timeout'):delay=4.8
    else:code,body=503,b'unavailable'
  if flag=='ip-500' and host=='api.ipify.org':code,body=500,b'internal error'
  if flag=='ip-primary-timeout' and host=='api.ipify.org':delay=4.4
  if flag=='ip-both-timeout' and host in ('api.ipify.org','4.ident.me'):delay=9.5
  if flag=='slow':delay=5
  write('https-begin',host=host,status=code,flag=flag,path=self.path[:50],delay=delay,source=self.client_address[0])
  if delay:time.sleep(delay)
  write('https',host=host,tls=self.connection.version(),group=getattr(self.connection,'pg_group',None),status=code,source=self.client_address[0],flag=flag,path=self.path[:50])
  self.send_response(code)
  if host=='hb.pghb.app':
   self.send_header('X-PGHB-Ray','local-qa')
   if self.path=='/f' and self.headers.get('X-PGHB-Nonce'):self.send_header('X-PGHB-Nonce',self.headers['X-PGHB-Nonce'])
   for k,v in [('IP','9.9.9.9' if flag!='wrong-exit' else '9.9.9.17'),('Country','JP'),('ASN','64512')]:
    self.send_header('X-PGHB-'+k,v)
  self.send_header('Content-Length',str(len(body))); self.end_headers()
  try:self.wfile.write(body)
  except OSError:pass
class LocalHTTPS(http.server.ThreadingHTTPServer):
 request_queue_size=32
 def finish_request(self,request,client_address):
  # Keep a half-open page connection independent of all other TLS listeners.
  start=clock()
  here=request.getsockname()[0]
  try:
   request.settimeout(4.5)
   with self.context.wrap_socket(request,server_side=True) as connection:
    write('tls-accept',start=start,ip=here,success=True)
    super().finish_request(connection,client_address)
  except (OSError,ssl.SSLError)as err:write('tls-errors',start=start,ip=here,error=type(err).__name__)
 def server_bind(self):
  socketserver.TCPServer.server_bind(self)
  self.server_name,self.server_port=self.server_address[:2]
HYBRID = 'X25519MLKEM768'
GROUPS = {4588: HYBRID, 29: 'X25519', 23: 'prime256v1', 24: 'secp384r1',
          30: 'X448', 25: 'secp521r1', 256: 'ffdhe2048', 257: 'ffdhe3072', 258: 'ffdhe4096'}
def server_hello(sock, direction, version, content_type, message_type, data):
    # RFC 8446 sections 4.1.3 and 4.2.8. The final ServerHello supplies
    # the negotiated group even when an earlier HelloRetryRequest was sent.
    if direction != 'write' or content_type != 22 or message_type != 2:
        return
    # Handshake header, legacy version, random, session ID, cipher suite,
    # compression and extension-vector length.
    offset = 4 + 2 + 32
    offset += 1 + data[offset] + 2 + 1 + 2
    while offset < len(data):
        kind, size = struct.unpack_from('!HH', data, offset)
        offset += 4
        if kind == 51 and size > 2:  # key_share with a public key
            group, = struct.unpack_from('!H', data, offset)
            sock.pg_group = GROUPS.get(group, group)
            return
        offset += size


def services():
 for addr,fam,port,isdns in [('9.9.9.9',S.AF_INET,53,True),('9.9.9.20',S.AF_INET,0,False),('2001:4860:99::20',S.AF_INET6,0,False)]:
  for tcp in [0,1]:
   s=S.socket(fam,S.SOCK_STREAM if tcp else S.SOCK_DGRAM)
   s.setsockopt(S.SOL_SOCKET,S.SO_REUSEADDR,1)
   s.bind((addr,port or (8443 if tcp else 23456)))
   if tcp:s.listen(64)
   loop(serve,s,tcp,isdns)
 cert=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);cert.load_cert_chain(str(D/'local.crt'),str(D/'local.key'))
 cert._msg_callback=server_hello
 if 'p384' in Path('/mnt/qa/opts').read_text().split():cert.set_ecdh_curve('secp384r1')
 for ip in ['0.0.0.0'] if (D/'dyn').is_file()else ['9.9.9.9','9.9.9.10']+(['9.9.10.'+str(v) for v in range(11,23)]if (D/'everyday').exists()else []):
  httpd=LocalHTTPS((ip,443),HTTPS)
  print('listener',ip,flush=True)
  httpd.context=cert
  loop(httpd.serve_forever)
 (D/'ready').touch()
 while True:time.sleep(10)
def target(v):
 return ('2001:4860:99::20',S.AF_INET6) if v=='6' else ('9.9.9.20',S.AF_INET)
def send(prefix,version,kind,timeout=1.55):
 begin=clock();addr,fam=target(version);tag='QA2-'+prefix+'-'+version+kind
 tcp=kind=='tcp';msg=tag.encode()+(b'\n' if tcp else b'')
 result=dict(tag=tag,version=version,proto=kind,t0=begin,echo=False)
 with S.socket(fam,S.SOCK_STREAM if tcp else S.SOCK_DGRAM)as s:
  s.settimeout(timeout)
  try:
   s.bind((('fd77:88::60' if version=='6' else '10.77.0.60')if prefix.startswith('secondary')else ('fd77:88::2' if version=='6' else '10.77.0.2'),0))
   s.connect((addr,8443 if tcp else 23456));result['connected']=clock()
   s.sendall(msg);r=exact(s,len(msg)) if tcp else s.recv(160)
   result['echo']=r==msg
   if tcp:result['retrans']=struct.unpack_from('=I',s.getsockopt(S.IPPROTO_TCP,11,128),100)[0]
  except (OSError,EOFError) as ex:result['error']=type(ex).__name__
 result['t1']=clock()
 return result
def group(prefix):
 with cf.ThreadPoolExecutor(4)as pool:return list(pool.map(lambda x:send(prefix,*x),[('4','tcp'),('4','udp'),('6','tcp'),('6','udp')]))
def continuous(duration):
 end=clock()+duration
 def persistent():
  n=0;tag=None;t0=None
  while clock()<end and not (D/'stop').exists():
   try:
    with S.create_connection(('9.9.9.20',8443),1.35) as s:
     s.settimeout(.85)
     while clock()<end and not (D/'stop').exists():
      n+=1;tag='QA2-keep-'+str(n);msg=tag.encode()+b'\n';t0=clock()
      s.sendall(msg);r=exact(s,len(msg))
      write('keep',tag=tag,t0=t0,ok=r==msg);time.sleep(.24)
   except (OSError,EOFError) as ex:write('keep',n=n,tag=tag,t0=t0,error=type(ex).__name__);time.sleep(.23)
 loop(persistent)
 n=0
 while clock()<end and not (D/'stop').exists():
  n+=1;t=clock()
  write('sent',n=n,probes=group('run'+str(n)),start=t)
  time.sleep(max(.04,.96-(clock()-t)))
def warm(name):
 sockets={}
 for v in ['4','6']:
  for k in ['tcp','udp']:
   addr,fam=target(v)
   sock=S.socket(fam,S.SOCK_STREAM if k=='tcp'else S.SOCK_DGRAM)
   sock.settimeout(2.1);sock.connect((addr,8443 if k=='tcp'else 23456))
   sockets[(v,k)]=sock
 pending={v:b'' for v in ('4','6')}
 def one(test):
  (v,k),sock=test
  token='QA2-warm-'+v+k+'-'+str(step)
  msg=(token+('\n' if k=='tcp'else '')).encode()
  record={'stage':stage,'step':step,'v':v,'proto':k,'tag':token,'start':clock(),'port':sock.getsockname()[1]}
  try:
   sock.sendall(msg)
   if k=='tcp':
    while True:
     while b'\n' not in pending[v]:
      block=sock.recv(4096)
      if not block:raise EOFError
      pending[v]+=block
     line,pending[v]=pending[v].split(b'\n',1)
     r=line+b'\n'
     write('received-stream',v=v,tag=line.decode(),current=token,phase=stage)
     if r==msg:break
   else:r=sock.recv(250)
   record.update(ok=r==msg)
  except (OSError,EOFError) as e:record['error']=type(e).__name__
  write('established',**record)
 end=clock()+150;step=0
 while not(D/'stop').exists() and clock()<end:
  step+=1;stage=(D/'stage').read_text().strip()
  with cf.ThreadPoolExecutor(4)as pool:list(pool.map(one,sockets.items()))
  time.sleep(.52)
 for sock in sockets.values():sock.close()
if __name__=='__main__':
 action=sys.argv[1]
 if action=='services':services()
 elif action=='established':warm(action)
 elif action=='watch':continuous(float(sys.argv[2]))
 else:print(json.dumps(group(action)))
