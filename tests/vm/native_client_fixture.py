"""Disposable offline router fixture. Never run outside a marked test VM."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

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
 # Locate the actual br-lan UCI object. Some vendor images put an
 # Ethernet port first, and some do not define a WAN at all.
 matches=[]
 for i in range(40):
  item=f'network.@device[{i}]'
  row=cmd('uci','-q','get',item,check=False)
  if row.returncode:break
  if cmd('uci','-q','get',item+'.name',check=False).stdout.strip()=='br-lan':matches.append(item)
 assert len(matches)==1,('br-lan UCI device',matches)
 bridge=matches[0]
 cmd('uci','-q','del_list',bridge+'.ports=pglan0',check=False)
 if cmd('uci','-q','get','network.wan',check=False).returncode:setuci('network.wan','interface')
 for key in ('network.wan6','network.lan.ip6addr','dhcp.@dnsmasq[0].server'):
  cmd('uci','-q','delete',key,check=False)
 # Explicit fixture prerequisite. The default-offload rejection case is tested separately.
 values={'network.lan.device':'br-lan','network.lan.proto':'static',
         'network.lan.ipaddr':'10.77.0.1','network.lan.netmask':'255.255.255.0',
         'network.wan.proto':'static','network.wan.device':'pgwan0','network.wan.ipaddr':'10.88.0.1',
         'network.wan.netmask':'255.255.255.0','network.wan.gateway':'10.88.0.2',
         'network.wan.ip6addr':'fd88::1/64','network.wan.ip6gw':'fd88::2',
         'dhcp.@dnsmasq[0].noresolv':'1','firewall.@defaults[0].flow_offloading':'0',
         'firewall.@defaults[0].flow_offloading_hw':'0','firewall.@zone[1].masq':'0'}
 commit_options(values,('network','dhcp','firewall'),
                [(bridge+'.ports','pglan0'),('network.lan.ip6addr','fd77:88::1/64'),
                 ('dhcp.@dnsmasq[0].server','9.9.9.9')])
 cmd('/etc/init.d/network','reload')
 deadline=time.monotonic()+45
 while time.monotonic()<deadline:
  lan=cmd('ubus','-t','3','call','network.interface.lan','status',check=False)
  try:reported=json.loads(lan.stdout)
  except ValueError:reported={}
  if reported.get('up') and any(row.get('address')=='10.77.0.1' for row in reported.get('ipv4-address',[])):break
  time.sleep(1)
 else:raise AssertionError(('netifd LAN topology not ready',lan.stdout,cmd('uci','show','network').stdout))
 cmd('ip','link','set','pglan0','master','br-lan')
 cmd('ip','route','replace','9.9.9.9/32','via','10.88.0.2','dev','pgwan0')
 cmd('ip','route','replace','9.9.9.10/32','via','10.88.0.2','dev','pgwan0')
 cmd('ip','-6','route','replace','2001:4860:99::9/128','via','fd88::2','dev','pgwan0')
 cmd('/etc/init.d/dnsmasq','restart');cmd('/etc/init.d/firewall','reload')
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
 backend={'log':{'loglevel':'warning'},'dns':{'hosts':{'one.test':'9.9.9.9','two.test':'9.9.9.10','api.ipify.org':'9.9.9.9','api64.ipify.org':'9.9.9.9','www.cloudflare.com':'9.9.9.9','www.google.com':'9.9.9.9','www.gstatic.com':'9.9.9.9','4.ident.me':'9.9.9.9','connectivity-check.ubuntu.com':'9.9.9.9','hb.pghb.app':'9.9.9.9'},'servers':['9.9.9.9']},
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
   # Let the archived worker's short-lived curl process be observed reliably.
   if self.headers.get('Host')=='www.gstatic.com' and (D/'observe-boundary').exists():time.sleep(.42)
   official=self.headers.get('Host')=='hb.pghb.app'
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
  server=TLS((host,443),Http)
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
    # Forwarders can reuse a TCP connection and split the two-byte length
    # across writes. Read complete frames and answer each query in order.
    self.request.settimeout(45)
    try:
     with self.request.makefile('rb') as stream:
      while True:
       prefix=stream.read(2)
       if len(prefix)!=2:return
       size=struct.unpack('!H',prefix)[0]
       if size<12:return
       data=stream.read(size)
       if len(data)!=size:return
       reply=dns(data);self.request.sendall(struct.pack('!H',len(reply))+reply)
    except OSError:return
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

def wait_openclash_ready(started):
 """The upstream init returns before check_core_status installs its rules."""
 import re,hashlib
 end=time.monotonic()+180;rows=[];streak=0;last_digest=None
 try:
  while time.monotonic()<end:
   log=Path('/tmp/openclash.log').read_text(errors='replace')
   lines=log.splitlines();starts=[i for i,l in enumerate(lines)if 'OpenClash Start Running...'in l]
   done=[]
   for i,line in enumerate(lines):
    if 'OpenClash Start Successful!'not in line:continue
    try:stamp=time.mktime(time.strptime(line[:19],'%Y-%m-%d %H:%M:%S'))
    except ValueError:continue
    if stamp>=int(started)and starts and i>starts[-1]:done.append(line)
   chain=cmd('nft','list','chain','inet','fw4','openclash_mangle_v6',check=False).stdout
   hook=cmd('nft','list','chain','inet','fw4','mangle_prerouting',check=False).stdout
   rules=cmd('ip','-6','rule','show',check=False).stdout
   routes=cmd('ip','-6','route','show','table','354',check=False).stdout
   udp=cmd('uci','-q','get','openclash.config.enable_v6_udp_proxy',check=False).stdout.strip()=='1'
   mode=cmd('uci','-q','get','openclash.config.ipv6_mode',check=False).stdout.strip()or'0'
   expected='default dev utun'if mode=='2'else'local default dev lo'
   ready=bool(done)and'jump openclash_mangle_v6'in hook and'0x162'in rules and expected in routes
   if udp:ready=ready and any('udp'in l and('tproxy ip6'in l if mode=='0'else'mark set'in l)for l in chain.splitlines())
   digest=hashlib.sha256(re.sub(r'counter packets \d+ bytes \d+','counter',chain+hook+rules+routes).encode()).hexdigest()
   streak=streak+1 if ready and digest==last_digest else(1 if ready else 0)
   last_digest=digest
   rows.append({'wall':time.time(),'uptime':time.monotonic(),'fresh_completion':done[-1:] ,'ready':ready,'stable_samples':streak,'kernel_identity':digest})
   if streak>=3:
    print('PASS fresh native OpenClash startup completed and actual IPv6 hooks/routes are stable',flush=True)
    return
   time.sleep(1)
  raise AssertionError('OpenClash native startup or IPv6 rules never completed: '+json.dumps(rows[-3:]))
 finally:
  Path('/tmp/pg-upstream-ready.json').write_text(json.dumps({'started':started,'samples':rows,'chain':chain,'hook':hook,'policy':rules,'routes':routes},indent=2))

def passwall_lists(bits=None,china=None):
 # Exercise the shipped client defaults unless a test requests a specific
 # policy. In particular, an empty proxy set cannot cover mixed nft elements.
 if bits is None:bits=os.getenv('PG_TEST_PASSWALL_LISTS','stock')
 if china is None:china=os.getenv('PG_TEST_PASSWALL_CHINA','stock')
 assert bits=='stock' or (len(bits)==4 and set(bits)<=set('01')),bits
 assert china in ('stock','0','direct','proxy'),china
 settings={}
 if bits!='stock':
  for key,flag in zip(('direct','proxy','block','gfw'),bits):
   settings['passwall.@global[0].use_'+key+'_list']=flag
 if china!='stock':settings['passwall.@global[0].chn_list']=china
 return settings

def client(case,verify_modules=True):
 started=time.monotonic()
 if verify_modules:assert_firmware_modules()
 # PassWall's real UI forces TPROXY when IPv6 transparency is enabled.
 # REDIRECT fixtures keep that option off: IPv6 forwarding is still tested,
 # but it is direct traffic, and must be blocked by Proxy Guard on failure.
 tcp_redirect=case in ('pwxr','pwsr')
 if tcp_redirect:case=case[:-1]
 if case in ('pwx','pws'):
  cmd('uci','-q','delete','passwall.fixture',check=False)
  values={'passwall.@global[0].enabled':'1','passwall.@global[0].node':'fixture','passwall.@global[0].node_socks_port':'1070',
   'passwall.@global[0].filter_proxy_ipv6':'0','passwall.@global[0].dns_mode':'tcp','passwall.@global[0].remote_dns':'9.9.9.9',
   **passwall_lists(),
   'passwall.@global_forwarding[0].ipv6_tproxy':'0'if tcp_redirect else'1','passwall.@global_forwarding[0].tcp_proxy_way':'redirect'if tcp_redirect else'tproxy','passwall.@global_forwarding[0].tcp_redir_ports':'1:65535',
   'passwall.@global_forwarding[0].udp_redir_ports':'1:65535','passwall.@global_delay[0].start_delay':'0',
   'passwall.fixture':'nodes','passwall.fixture.remarks':'Offline controlled SOCKS','passwall.fixture.type':'Xray'if case=='pwx'else'sing-box',
   'passwall.fixture.protocol':'socks','passwall.fixture.address':'10.88.0.2','passwall.fixture.port':'18080','passwall.fixture.version':'5'}
  path=D/'wire-protocol.json'
  if path.is_file():
   assert case=='pwx','extra wire protocols use the actual Xray-backed PassWall client'
   spec=json.loads(path.read_text())
   kind=spec['name']
   values['passwall.fixture.protocol']=kind
   values['passwall.fixture.port']=spec['port']
   values['passwall.fixture.transport']='raw'
   if kind=='trojan':
    # Some clients use a private trust store. Bind the ephemeral test
    # certificate explicitly and keep the expected server name.
    import hashlib
    pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert((D/'cert.pem').read_text())).hexdigest().upper()
    values['passwall.fixture.tls_pinSHA256']=pin
    print('INFO private Trojan certificate SHA256',pin,flush=True)
    values.update({'passwall.fixture.password':spec['id'],'passwall.fixture.tls':'1',
                   'passwall.fixture.tls_serverName':'one.test'})
   else:
    values['passwall.fixture.uuid']=spec['id']
    if kind=='vmess':values['passwall.fixture.security']='auto'
  commit_options(values,('passwall',))
  if path.is_file():print('INFO actual offline wire protocol '+spec['name'],flush=True)
  cmd('/etc/init.d/passwall','enable');cmd('/etc/init.d/passwall','restart',timeout=180)
 elif case.startswith('p2'):
  cmd('uci','-q','delete','passwall2.fixture',check=False)
  values={'passwall2.@global[0].enabled':'1','passwall2.@global[0].node':'fixture','passwall2.@global[0].node_socks_port':'1070',
   'passwall2.@global[0].direct_dns_protocol':'udp','passwall2.@global[0].direct_dns':'9.9.9.9','passwall2.@global[0].remote_dns_protocol':'tcp',
   'passwall2.@global[0].remote_dns':'9.9.9.9','passwall2.@global_forwarding[0].ipv6_tproxy':'1','passwall2.@global_forwarding[0].tcp_proxy_way':'tproxy',
   'passwall2.@global_delay[0].start_delay':'0','passwall2.@global_delay[0].start_daemon':'1',
   'passwall2.fixture':'nodes','passwall2.fixture.remarks':'Offline controlled SOCKS','passwall2.fixture.type':'Xray'if case=='p2x'else'sing-box',
   'passwall2.fixture.protocol':'socks','passwall2.fixture.address':'10.88.0.2','passwall2.fixture.port':'18080','passwall2.fixture.version':'5'}
  commit_options(values,('passwall2',));cmd('/etc/init.d/passwall2','enable');cmd('/etc/init.d/passwall2','restart',timeout=150)
 elif case.startswith(('oc','nk')):
  profile={'port':8080,'socks-port':1080,'mixed-port':7890,'redir-port':7891,'tproxy-port':7892,'allow-lan':True,'bind-address':'*','ipv6':True,
   'mode':'rule','log-level':'info','external-controller':'127.0.0.1:9090','profile':{'store-selected':False},
   'hosts':{'one.test':'9.9.9.9','two.test':'9.9.9.10','api.ipify.org':'9.9.9.9','www.cloudflare.com':'9.9.9.9','www.gstatic.com':'9.9.9.9','4.ident.me':'9.9.9.9','connectivity-check.ubuntu.com':'9.9.9.9','hb.pghb.app':'9.9.9.9'},
   'proxies':[{'name':'offline-fixture','type':'socks5','server':'10.88.0.2','port':18080,'udp':True}],
   'rules':['MATCH,offline-fixture'],'dns':{'enable':True,'listen':'[::]:1053','ipv6':True,'enhanced-mode':'redir-host','default-nameserver':['9.9.9.9'],'nameserver':['udp://9.9.9.9']},
   'tun':{'enable':case.endswith('t'),'device':'nikki'if case.startswith('nk')else'utun','stack':'mixed','auto-route':False,'auto-detect-interface':False}}
  if case.startswith('nk'):
   dest=Path('/etc/nikki/profiles/offline.yaml');dest.parent.mkdir(exist_ok=True);dest.write_text(json.dumps(profile))
   values={'nikki.config.enabled':'1','nikki.config.profile':'file:offline.yaml','nikki.proxy.tcp_mode':'tun'if case.endswith('t')else'redirect',
    'nikki.proxy.udp_mode':'tun'if case.endswith('t')else'tproxy','nikki.mixin.dns_mode':'redir-host',
    'nikki.mixin.dns_nameserver':'1','nikki.log.clear_at_stop':'0','nikki.mixin.ui_url':'','nikki.log.scheduled_clear':'0'}
   # Keep the client's default local SOCKS authentication enabled.
   for index in range(20):
    row=cmd('uci','-q','get',f'nikki.@nameserver[{index}].type',check=False)
    if row.returncode:break
    cmd('uci','-q','delete',f'nikki.@nameserver[{index}].nameserver',check=False);cmd('uci','add_list',f'nikki.@nameserver[{index}].nameserver=udp://9.9.9.9')
   commit_options(values,('nikki',));cmd('/etc/init.d/nikki','enable');cmd('/etc/init.d/nikki','restart',timeout=180)
  else:
   dest=Path('/etc/openclash/config/offline.yaml');dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(profile))
   core=Path('/etc/openclash/core/clash_meta');core.parent.mkdir(parents=True,exist_ok=True)
   candidate=next(p for p in (Path('/mnt/pg-clients/tools/mihomo'),Path('/usr/libexec/mihomo'),Path('/usr/bin/mihomo')) if p.is_file())
   if candidate.resolve()!=core.resolve():shutil.copyfile(candidate,core)
   core.chmod(0o755)
   values={'openclash.config.config_path':str(dest),'openclash.config.enable':'1','openclash.config.en_mode':'redir-host-tun'if case.endswith('t')else'redir-host',
    'openclash.config.core_type':'Meta','openclash.config.ipv6_enable':'1','openclash.config.enable_v6_udp_proxy':'1','openclash.config.enable_custom_dns':'0','openclash.config.router_self_proxy':'1',
    'openclash.config.disable_udp_quic':'0','openclash.config.geo_auto_update':'0','openclash.config.geosite_auto_update':'0',
    'openclash.config.china_ip_route':'0','openclash.config.china_ip6_route':'0','openclash.config.proxy_mode':'rule'}
   commit_options(values,('openclash',));cmd('/etc/init.d/openclash','enable');started=time.time();cmd('/etc/init.d/openclash','restart',timeout=180)
   wait_openclash_ready(started)
 elif case.startswith('hp'):
  values={'homeproxy.fixture':'node','homeproxy.fixture.type':'socks','homeproxy.fixture.address':'10.88.0.2','homeproxy.fixture.port':'18080',
   'homeproxy.config.main_node':'fixture','homeproxy.config.main_udp_node':'same','homeproxy.config.routing_mode':'global',
   'homeproxy.config.proxy_mode':'tun'if case.endswith('t')else'redirect_tproxy','homeproxy.config.routing_port':'',
   'homeproxy.config.dns_server':'tcp://9.9.9.9','homeproxy.config.ipv6_support':'1','homeproxy.control.lan_proxy_mode':'global'}
  commit_options(values,('homeproxy',));cmd('/etc/init.d/homeproxy','enable');cmd('/etc/init.d/homeproxy','restart',timeout=150)
 else:raise ValueError('unknown client case '+case)
 measure('native-proxy-client',started)
 print('PASS actual upstream init invoked '+case,flush=True)
def configure(case):
 setup()
 client(case,verify_modules=False)
if __name__=='__main__':
 if sys.argv[1]=='setup':setup()
 elif sys.argv[1]=='servers':servers()
 elif sys.argv[1]=='client':client(sys.argv[2])
 elif sys.argv[1]=='configure':configure(sys.argv[2])
