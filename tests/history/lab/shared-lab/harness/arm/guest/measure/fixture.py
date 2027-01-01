"""Disposable offline router fixture. Never run outside a marked test VM."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import os,sys,subprocess,json,time,ssl,http.server,socket,socketserver,threading,struct,shlex,shutil,tempfile,uuid
assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
D=Path('/tmp/pg-offline-fixture');D.mkdir(exist_ok=True)
def cmd(*args,check=True,timeout=120,input=None):
 # An upstream daemon may retain init stdout after its parent exits. A file
 # keeps the real parent exit/timeout meaningful without waiting for pipe EOF.
 with tempfile.TemporaryFile(mode='w+t')as capture:
  p=subprocess.run(args,stdout=capture,stderr=subprocess.STDOUT,text=True,check=False,timeout=timeout,input=input)
  capture.seek(0);p.stdout=capture.read();p.stderr=''
  if check and p.returncode:raise subprocess.CalledProcessError(p.returncode,args,p.stdout,p.stderr)
  return p
def bg(args,log):
 f=(D/log).open('ab');return subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
def setuci(key,value):
 cmd('uci','set',key+'='+str(value))
def commit_options(values,packages,lists=()):
 commands=[f'set {key}={shlex.quote(str(value))}' for key,value in values.items()]
 commands.extend(f'add_list {key}={shlex.quote(str(value))}' for key,value in lists)
 commands.extend('commit '+package for package in packages)
 response=cmd('uci','batch',input='\n'.join(commands)+'\n')
 assert not response.stdout.strip(),response.stdout
def ip_batch(commands,options=()):
 cmd('ip',*options,'-batch','-',input='\n'.join(commands)+'\n')
def measure(phase,started):
 directory=Path('/mnt/pg-evidence')
 if directory.is_mount():
  finished=time.monotonic()
  with (directory/'native-fixture-timing.jsonl').open('a') as report:
   report.write(json.dumps({'phase':phase,'finished_uptime':finished,
                            'seconds':round(finished-started,3)})+'\n')
def assert_firmware_modules():
 # Bundled vendor kernel modules must survive lab package setup unchanged.
 # Equal version/vermagic strings do not establish ABI compatibility.
 import hashlib
 changed=[]
 for rom in Path('/rom/lib/modules').rglob('*.ko'):
  live=Path(str(rom).replace('/rom/','/',1))
  if not live.is_file() or hashlib.sha256(live.read_bytes()).digest()!=hashlib.sha256(rom.read_bytes()).digest():
   changed.append(str(live))
 assert not changed,'Lab preparation replaced bundled firmware modules: '+repr(changed)
def setup():
 started=time.monotonic()
 assert_firmware_modules()
 measure('kernel-modules',started)
 network_started=time.monotonic()
 assert cmd('ip','netns','list').stdout.strip()=='','fresh namespace fixture required'
 cmd('ip','netns','add','pgwan');cmd('ip','netns','add','pglan')
 ip_batch(['link add pgwan0 type veth peer name pgwan1','link set pgwan1 netns pgwan',
           'link add pglan0 type veth peer name pglan1','link set pglan1 netns pglan',
           'link set pglan0 master br-lan','link set pglan0 up'])
 for ns,iface,ip4,ip6 in [('pgwan','pgwan1','10.88.0.2/24','fd88::2/64'),('pglan','pglan1','10.77.0.2/24','fd77:88::2/64')]:
  ip_batch(['link set lo up',f'link set {iface} up',f'addr add {ip4} dev {iface}'],('-n',ns))
  cmd('ip','-n',ns,'-6','addr','add',ip6,'dev',iface,'nodad')
 ip_batch(['addr add 9.9.9.9/32 dev lo','addr add 9.9.9.10/32 dev lo',
           'route replace 10.77.0.0/24 via 10.88.0.1'],('-n','pgwan','-4'))
 ip_batch(['addr add 2001:4860:99::9/128 dev lo nodad','route replace fd77:88::/64 via fd88::1'],
          ('-n','pgwan','-6'))
 cmd('ip','-n','pglan','route','replace','default','via','10.77.0.1')
 cmd('ip','-n','pglan','-6','route','replace','default','via','fd77:88::1')
 deadline=time.monotonic()+45
 while time.monotonic()<deadline:
  lan=cmd('ubus','-t','3','call','network.interface.lan','status',check=False)
  try:reported=json.loads(lan.stdout)
  except ValueError:reported={}
  if reported.get('up') and any(row.get('address')=='10.77.0.1' for row in reported.get('ipv4-address',[])):break
  time.sleep(1)
 else:raise AssertionError(('netifd LAN topology not ready',lan.stdout,cmd('uci','show','network').stdout))
 cmd('ip','link','set','pglan0','master','br-lan')
 cmd('ip','link','set','pglan0','up')
 cmd('ip','link','set','pgwan0','master','br-labwan')
 cmd('ip','link','set','pgwan0','up')
 cmd('ip','link','set','br-labwan','up')
 deadline=time.monotonic()+40
 while time.monotonic()<deadline:
  if all(cmd('ping',*opt,'-c','1','-W','1',addr,check=False).returncode==0 for opt,addr in [((), '10.88.0.2'),(('-6',),'fd88::2')]):break
  time.sleep(1)
 else:raise AssertionError(('isolated bridge peer unavailable',cmd('ip','-br','addr').stdout))
 cmd('ip','route','replace','9.9.9.9/32','via','10.88.0.2','dev','br-labwan')
 cmd('ip','route','replace','9.9.9.10/32','via','10.88.0.2','dev','br-labwan')
 cmd('ip','-6','route','replace','2001:4860:99::9/128','via','fd88::2','dev','br-labwan')
 cmd('sysctl','-w','net.ipv4.ip_forward=1','net.ipv6.conf.all.forwarding=1')
 measure('private-network',network_started)
 tls_started=time.monotonic()
 cert=D/'cert.pem';key=D/'key.pem'
 key_profile=os.getenv('PG_TEST_FIXTURE_HTTPS_KEY','rsa-2048')
 key_options={
  'rsa-2048':('rsa:2048',),
  'ecdsa-p256':('ec','-pkeyopt','ec_paramgen_curve:prime256v1'),
 }
 assert key_profile in key_options,key_profile
 cmd('openssl','req','-x509','-newkey',*key_options[key_profile],'-nodes','-days','3','-keyout',str(key),'-out',str(cert),'-subj','/CN=Proxy Guard offline fixture',
  '-addext','subjectAltName=DNS:one.test,DNS:two.test,DNS:api.ipify.org,DNS:api64.ipify.org,DNS:www.cloudflare.com,DNS:www.google.com,DNS:www.gstatic.com,DNS:4.ident.me,DNS:connectivity-check.ubuntu.com,DNS:hb.pghb.app',
  '-addext','basicConstraints=critical,CA:TRUE',timeout=90)
 if key_profile!='rsa-2048':
  fingerprint=cmd('openssl','x509','-in',str(cert),'-noout','-sha256','-fingerprint').stdout.strip()
  print(f'INFO offline HTTPS key {key_profile} {fingerprint}',flush=True)
 with open('/etc/ssl/certs/ca-certificates.crt','ab')as out:out.write(b'\n'+cert.read_bytes())
 backend={'log':{'loglevel':'warning','access':str(D/'backend.access')},'dns':{'hosts':{'one.test':'9.9.9.9','two.test':'9.9.9.10','api.ipify.org':'9.9.9.9','api64.ipify.org':'9.9.9.9','www.cloudflare.com':'9.9.9.9','www.google.com':'9.9.9.9','www.gstatic.com':'9.9.9.9','4.ident.me':'9.9.9.9','connectivity-check.ubuntu.com':'9.9.9.9','hb.pghb.app':'9.9.9.9'},'servers':['9.9.9.9']},
 'inbounds':[{'listen':'10.88.0.2','port':18080,'protocol':'socks','settings':{'auth':'noauth','udp':True,'ip':'10.88.0.2'}}],
 'outbounds':[{'protocol':'freedom','settings':{'domainStrategy':'UseIP'}}]}
 protocol=os.environ.get('PG_TEST_PROXY_PROTOCOL','socks')
 if protocol!='socks':
  assert protocol in ('vmess','vless','trojan')
  credential=str(uuid.uuid4())
  port={'vmess':18101,'vless':18102,'trojan':18103}[protocol]
  link={'listen':'10.88.0.2','port':port,'protocol':protocol,
        'settings':{'clients':[{'password':credential} if protocol=='trojan' else {'id':credential}]},
        'streamSettings':{'network':'raw'}}
  if protocol=='vless':link['settings']['decryption']='none'
  if protocol=='trojan':
   link['streamSettings'].update(security='tls',tlsSettings={'certificates':[{'certificateFile':str(cert),'keyFile':str(key)}]})
  backend['inbounds'].append(link)
  unit=D/'wire-protocol.json';unit.write_text(json.dumps({'name':protocol,'port':port,'id':credential}));unit.chmod(0o600)
 (D/'backend.json').write_text(json.dumps(backend))
 proxy=bg(['ip','netns','exec','pgwan','/usr/bin/xray','run','-config',str(D/'backend.json')],'backend.log')
 peer=bg(['ip','netns','exec','pgwan','python3','-B',__file__,'servers'],'servers.log')
 deadline=time.monotonic()+50
 while time.monotonic()<deadline:
  opened=(D/'servers.log').read_text(errors='replace')
  assert peer.poll() is None and proxy.poll() is None,(opened,(D/'backend.log').read_text(errors='replace'))
  if 'SERVERS_READY' in opened:break
  time.sleep(.4)
 else:raise AssertionError(('peer did not bring up actual network services',opened))
 check=json.loads(cmd('ip','-j','route','get','10.77.0.2').stdout)[0]
 assert check['dev']=='br-lan' and 'gateway'not in check,('fixture LAN return route',check)
 cmd('ip','netns','exec','pglan','ping','-c','1','-W','3','10.77.0.1')
 cmd('ip','netns','exec','pglan','ping','-6','-c','1','-W','3','fd77:88::1')
 measure('private-peer-and-tls',tls_started)
 measure('private-fixture',started)
 print('PASS offline gateway, LAN return route, IPv4/IPv6 management, backend SOCKS, DNS and HTTPS fixtures prepared',flush=True)
def servers():
 class Http(http.server.BaseHTTPRequestHandler):
  def do_GET(self):
   h=self.headers.get('Host')
   probe=h in ('www.gstatic.com','connectivity-check.ubuntu.com','hb.pghb.app')
   delayed=probe and Path('/tmp/pg-delay').exists()
   with open('/mnt/pg-evidence/peer-web.jsonl','a') as out:
    print(json.dumps(dict(t=time.monotonic(),name=h,delayed=delayed)),file=out,flush=True)
   if delayed:time.sleep(7)
   if self.path.startswith('/client/'):
    body=json.dumps(dict(local=self.connection.getsockname()[0],src=self.client_address[0],path=self.path)).encode()
    self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body);return
   official=h=='hb.pghb.app' 
   if official:code,body=200,'ネットは広大だわ'.encode()
   elif '/generate_204'in self.path or self.path=='/health' or self.headers.get('Host')=='connectivity-check.ubuntu.com':code,body=204,b''
   elif '/cdn-cgi/trace'in self.path:code,body=200,b'ip=9.9.9.9\ncolo=NRT\nts=1793400000\n'
   else:code,body=200,b'9.9.9.9\n'
   self.send_response(code)
   self.send_header('Content-Length',str(len(body)))
   if official:
    self.send_header('X-PGHB-IP','9.9.9.9')
    self.send_header('X-PGHB-Ray','offline-fixture')
    nonce=self.headers.get('X-PGHB-Nonce')
    if self.path=='/f' and nonce:self.send_header('X-PGHB-Nonce',nonce)
   self.end_headers();self.wfile.write(body)
  def log_message(self,*args):pass
 for host in ['9.9.9.9','9.9.9.10','2001:4860:99::9']:
  context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(D/'cert.pem',D/'key.pem')
  class TLS(http.server.ThreadingHTTPServer):
   address_family=socket.AF_INET6 if ':' in host else socket.AF_INET
   def finish_request(self,request,address):
    request.settimeout(3)
    try:
     with context.wrap_socket(request,server_side=True)as secure:Http(secure,address,self)
    except OSError:request.close()
  for port in [443,8443]:
   server=TLS((host,port),Http)
   threading.Thread(target=server.serve_forever,daemon=True).start()
 def dns(data):
  if len(data)<12:return b''
  at=12
  while at<len(data)and data[at]:
   size=data[at];at+=1+size
  at+=1
  if at+4>len(data):return b''
  kind=struct.unpack('!H',data[at:at+2])[0];end=at+4
  raw=socket.inet_pton(socket.AF_INET,'9.9.9.9')if kind==1 else socket.inet_pton(socket.AF_INET6,'2001:4860:99::9')if kind==28 else None
  answer=b'\xc0\x0c'+struct.pack('!HHIH',kind,1,30,len(raw))+raw if raw else b''
  return data[:2]+b'\x81\x80\x00\x01'+struct.pack('!H',int(raw is not None))+b'\x00\x00\x00\x00'+data[12:end]+answer
 class TCP(socketserver.BaseRequestHandler):
  def handle(self):
   if self.server.server_address[1]==53:
    data=self.request.recv(2)
    if len(data)!=2:return
    size=struct.unpack('!H',data)[0];data=b''
    while len(data)<size:
     q=self.request.recv(size-len(data))
     if not q:return
     data+=q
    reply=dns(data);self.request.sendall(struct.pack('!H',len(reply))+reply)
   else:
    self.request.settimeout(120)
    try:
     while True:
      data=self.request.recv(4096)
      if not data:return
      self.request.sendall(data)
    except OSError:pass
 class UDP(socketserver.BaseRequestHandler):
  def handle(self):
   data,sock=self.request
   sock.sendto(dns(data)if self.server.server_address[1]==53 else data,self.client_address)
 class T(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True
 class U(socketserver.ThreadingUDPServer):allow_reuse_address=True;daemon_threads=True
 class T6(T):address_family=socket.AF_INET6
 class U6(U):address_family=socket.AF_INET6
 for address in ['9.9.9.9','2001:4860:99::9']:
  for port in [53,23456]:
   for cls,handler in [(T if ':'not in address else T6,TCP),(U if ':'not in address else U6,UDP)]:
    server=cls((address,port),handler);threading.Thread(target=server.serve_forever,daemon=True).start()
 print('SERVERS_READY',flush=True)
 while True:time.sleep(30)


if __name__=='__main__':
 assert Path('/.pg-arm-lab').exists() and not Path('/sys/class/net/eth0').exists()
 if sys.argv[1]=='setup':setup()
 elif sys.argv[1]=='servers':servers()
