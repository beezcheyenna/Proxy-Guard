#!/usr/bin/env python3
"""Native heartbeat/API acceptance. ONLY in a disposable, disconnected OpenWrt VM.
Uses real curl, TLS, SOCKS, HTTP API authentication and nftables. The endpoint is a local
fixture on a disconnected guest.
"""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from pathlib import Path
import fcntl,json,math,os,subprocess,sys,time,threading,socket,ssl,select,struct,urllib.request,urllib.error,http.server,socketserver,concurrent.futures
assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
ROOT=Path('/tmp/hb-acceptance');ROOT.mkdir(exist_ok=True)
RESULT=[];COUNTS=[]
def run(*args,check=True):
 p=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=45)
 if check and p.returncode:raise AssertionError((args,p.returncode,p.stdout[-4000:]))
 return p.stdout
def shell(cmd):return run('sh','-c',cmd)
def check(value,name):
 if not value:raise AssertionError(name)
 RESULT.append(name);print('PASS',name,flush=True)
def wait(fn,seconds=35):
 end=time.monotonic()+seconds
 while time.monotonic()<end:
  value=fn()
  if value:return value
  time.sleep(.4)
 raise AssertionError('condition timeout')
def uci(options):
 script=''.join("set proxy_guard.main.%s='%s'\n"%(k,v) for k,v in options.items())+'commit proxy_guard\n'
 p=subprocess.run(['uci','batch'],input=script,text=True,capture_output=True)
 assert p.returncode==0,p.stderr
def state():return json.loads(run('ubus','-S','call','proxy_guard','status'))
def confirm_change(timeout=50, trace=None):
 # A direct UCI commit may be picked up by the production setup observer
 # before the explicit local apply. Confirm the actual transaction, regardless
 # of which path won the lock. Never skip self-check or force a confirmation.
 owned={}
 def ready():
  info=json.loads(run('ubus','-S','call','proxy_guard','setup_info','{"ubus_rpc_session":"local"}'))
  tx=info.get('transaction')
  if trace is not None:
   sample={key:tx.get(key) for key in ('phase','verification','expires_at','expires_uptime') if key in tx} if tx else {}
   sample['uptime']=time.monotonic()
   with trace.open('a') as log:log.write(json.dumps(sample)+'\n')
  if not tx:
   result=json.loads(run('ubus','-S','call','proxy_guard','apply','{"confirm_flow":true}',check=False))
   assert result.get('ok') or 'setup_transaction_busy' in str(result),result
   if result.get('ok') and not result.get('confirmation_required'):return {'confirmed':True}
   if result.get('transaction'):owned.update(result['transaction'])
   return False
  if tx.get('phase')!='confirming':return False
  if tx.get('claimable'):
   reply=json.loads(run('ubus','-S','call','proxy_guard','setup_claim',check=False))
   if not reply.get('ok'):
    assert any(e in str(reply) for e in ('setup_transaction_busy','setup_no_pending_transaction',
                                         'setup_transaction_owner_mismatch')),reply
    return False
   tx=reply['transaction']
  if not tx.get('token') and tx.get('id')==owned.get('id'):tx['token']=owned.get('token')
  if os.getenv('PG_TEST_API_SCOPE_NOTICE')=='1':
   with Path('/mnt/pg-evidence/setup-scope-warning.jsonl').open('a') as capture:
    capture.write(json.dumps({k:tx.get(k) for k in ('phase','verification','api_scope_changed')})+'\n')
  if not tx.get('token'):
   # The lock owner may still be writing the claimable transaction while
   # this read-only RPC observes it. Poll again instead of assuming a token.
   return False
  reply=json.loads(run('ubus','-S','call','proxy_guard','setup_confirm',
                  json.dumps({'id':tx['id'],'token':tx['token']}),check=False))
  if not reply.get('ok'):
   assert 'setup_transaction_busy' in str(reply) or 'setup_no_pending_transaction' in str(reply),reply
   return False
  return reply
 wait(ready,timeout)
def apply(options):
 uci(options);confirm_change()
 wait(lambda:state().get('enforcement') not in ('unverified','missing'),22)
 if os.getenv('PG_TEST_STABILITY'):
  exports=Path('/mnt/pg-evidence')
  with (exports/'applied-options.jsonl').open('a') as file:
   saved={key:run('uci','-q','get','proxy_guard.main.'+key).strip() for key in options}
   file.write(json.dumps({'requested':options,'committed':saved,'status':state()})+'\n')
  assert saved==options,(options,saved)
  if 'check_mode' in options:wait(lambda:state()['check_mode']==options['check_mode'],18)
def rpc(sid,obj,method,p=None):
 data=json.dumps({'jsonrpc':'2.0','id':1,'method':'call','params':[sid,obj,method,p or {}]}).encode()
 req=urllib.request.Request('http://127.0.0.1/ubus',data,{'Content-Type':'application/json'})
 with urllib.request.urlopen(req,timeout=20 if method=='test_proxy' else 8)as f:return json.load(f)
API_URL='https://127.0.0.1/cgi-bin/proxy-guard-api'
API_UUID=Path('/var/run/proxy-guard/api-uuid')
# The isolated router's local web server uses its disposable test certificate.
API_TLS=ssl._create_unverified_context()
def http_api(uuid,route='status',payload=None,headers=None,base=API_URL):
 request_headers=dict(headers or {})
 if uuid:request_headers['Authorization']='Bearer '+uuid
 data=None if payload is None else json.dumps(payload).encode()
 if data is not None:request_headers.setdefault('Content-Type','application/json')
 request=urllib.request.Request(base+'/'+route,data,request_headers)
 try:
  reply=urllib.request.urlopen(request,context=API_TLS,timeout=22)
 except urllib.error.HTTPError as error:
  reply=error
 with reply:return reply.code,json.load(reply)

def call(uuid,method,params=None):
 route={'request_block':'block','cancel_block':'cancel'}.get(method,method)
 if params and params.get('refresh'):route='diagnostics'
 body=(params or {}) if route in ('block','cancel') else None
 for attempt in range(8):
  code,value=http_api(uuid,route,body)
  if value.get('error')!='busy':return value
  time.sleep(.25)
 return value

def uuid_value():
 try:
  with API_UUID.open() as file:return file.readline().strip()
 except FileNotFoundError:return False

def is_error(reply):
 return 'error' in reply or reply.get('result',[1])[0]!=0 or not reply['result'][1].get('ok',True)
ONE_TIMEOUT=False
INJECTED_TIMEOUT_AT=None
RETRY_RESPONSE_DELAY=0.0
RETRY_DELAY_FROM_SOCKS=0.0
RETRY_DELAY_PENDING=False
SOCKS_CONNECTIONS={}
RETRY_TIMINGS=[]
REQUEST_WAITING=threading.Event()
RELEASE_RESPONSE=threading.Event()
mode={'web-one':'good','web-two':'good','public':'good','diagnostic':'good','primary_ip':'good','backup_ip':'good'}
PUBLIC_BODY='ネットは広大だわ'.encode()
PGHB_CALLS=[]
FLOW_PROCESSES={}
DETAIL_HEADERS={
 'Ciphers-SHA1':'MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=',
 'Cipher':'AEAD-CHACHA20-POLY1305-SHA256',
 'City':'Tokyo',
 'Client-Port':'49321',
 'Client-TCP':'false',
 'Continent':'AS',
 'Delivery-Rate':'184320',
 'Edge-IP':'2001:db8::5',
 'Edge-Port':'443',
 'Edge-Time':'28',
 'Extensions-LE':'MDEyMzQ1Njc4OTAxMjM0NTY3ODk=',
 'HTTP':'HTTP/2',
 'Host':'hb.pghb.app',
 'Method':'GET',
 'Path':'/f',
 'QUIC-RTT':'0',
 'Received-MS':'0',
 'Region':'Tokyo',
 'Region-Code':'13',
 'Request-ID':'00000000-0000-4000-8000-000000000041',
 'TCP-RTT':'1.2',
 'TLS-Extensions':'dGVzdC1maW5nZXJwcmludA==',
 'TLS-Hello':'312',
 'Timestamp':'1794541291',
}
DETAIL_METADATA={
 'asn':64501,
 'cipher':DETAIL_HEADERS['Cipher'],
 'ciphers_sha1':DETAIL_HEADERS['Ciphers-SHA1'],
 'city':'Tokyo',
 'client_port':49321,
 'client_tcp':False,
 'continent':'AS',
 'country':'JP',
 'delivery_rate':184320,
 'edge_ip':'2001:db8::5',
 'edge_port':443,
 'edge_ms':28,
 'extensions_le':DETAIL_HEADERS['Extensions-LE'],
 'http':'HTTP/2',
 'host':'hb.pghb.app',
 'ip':'203.0.113.7',
 'method':'GET',
 'path':'/f',
 'quic_rtt_ms':0,
 'ray':'abcdef123-NRT',
 'received_ms':0,
 'region':'Tokyo',
 'region_code':'13',
 'request_id':DETAIL_HEADERS['Request-ID'],
 'tcp_rtt_ms':1.2,
 'tls':'TLSv1.3',
 'tls_extensions':DETAIL_HEADERS['TLS-Extensions'],
 'tls_hello_bytes':312,
 'timestamp':1794541291,
}
BASIC_METADATA={key:DETAIL_METADATA[key] for key in ('asn','country','ip','ray','tls')}

class HTTP(http.server.BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def do_GET(self):
  global ONE_TIMEOUT,INJECTED_TIMEOUT_AT,RETRY_DELAY_PENDING
  from urllib.parse import urlparse
  u=urlparse(self.path);COUNTS.append((time.monotonic(),u.path))
  path=u.path;public=path in ('/','/f')
  website=self.headers.get('Host','web-one.test').split('.')[0]
  kind=mode['diagnostic' if path=='/f' else 'public' if public else 'primary_ip' if path=='/ip' else 'backup_ip' if path=='/backup' else website]
  if path=='/' and ONE_TIMEOUT:
   ONE_TIMEOUT=False
   INJECTED_TIMEOUT_AT=time.monotonic()
   RETRY_DELAY_PENDING=max(RETRY_RESPONSE_DELAY,RETRY_DELAY_FROM_SOCKS)>0
   kind='timeout'
  elif path=='/' and RETRY_DELAY_PENDING:
   RETRY_DELAY_PENDING=False
   kind='retry_delay'
  nonce=self.headers.get('X-PGHB-Nonce')
  if public:PGHB_CALLS.append((time.monotonic(),path,nonce,kind))
  if kind in ('timeout','stall_good'):time.sleep(5)
  if kind=='slow_good':time.sleep(.9)
  retry_timing=None
  if kind=='retry_delay':
   received=time.monotonic()
   peer_port=self.client_address[1]
   accepted=SOCKS_CONNECTIONS.get(peer_port)
   retry_timing={'socks_accepted':accepted,'request_received':received}
   if RETRY_DELAY_FROM_SOCKS:
    assert accepted is not None,'the retry must have used the fixture SOCKS path'
    time.sleep(max(0,accepted+RETRY_DELAY_FROM_SOCKS-received))
   else:time.sleep(RETRY_RESPONSE_DELAY)
   retry_timing['response_ready']=time.monotonic()
   RETRY_TIMINGS.append(retry_timing)
  if kind in ('hold_success','hold_wrong_ip'):
   REQUEST_WAITING.set()
   RELEASE_RESPONSE.wait(12)
  if kind=='deny':code,body=403,b'denied'
  elif kind=='redirect':code,body=302,b'login'
  elif kind=='empty':code,body=200,b''
  elif kind=='malformed':code,body=200,b'<html>login</html>'
  elif public:
   code,body=200,PUBLIC_BODY+(b'\n' if kind=='newline' else b'')
  elif path in ('/ip','/backup'):code,body=200,b'203.0.113.8' if kind=='wrong_ip' else b'203.0.113.7'
  else:code,body=204,b''
  try:
   self.send_response(code);self.send_header('Content-Length',str(len(body)));self.send_header('Content-Type','text/plain' if public else 'application/json')
   if public:
    addresses={'wrong_ip':'203.0.113.8','hold_wrong_ip':'203.0.113.8','invalid_ip':'invalid-address','ipv6_only':'2001:db8::7'}
    if kind!='no_ip':self.send_header('X-PGHB-IP',addresses.get(kind,'203.0.113.7'))
    self.send_header('X-PGHB-Country','JP');self.send_header('X-PGHB-ASN','64501')
    self.send_header('X-PGHB-Ray','abcdef123-NRT');self.send_header('X-PGHB-TLS','TLSv1.3')
    self.send_header('CF-Cache-Status','HIT')
    if path=='/f':
     if nonce and kind!='missing_nonce':self.send_header('X-PGHB-Nonce','stale' if kind=='wrong_nonce' else nonce)
     self.send_header('CF-Access-Client-Secret','must-not-copy')
     for name, value in DETAIL_HEADERS.items():self.send_header('X-PGHB-'+name,value)
     self.send_header('X-PGHB-Metro-Code','001')
     self.send_header('X-PGHB-Future','second  value')
     self.send_header('x-pghb-future','<b>literal</b>')
   if code==302:self.send_header('Location','https://web-one.test/login')
   self.end_headers();self.wfile.write(body)
   if retry_timing:retry_timing['response_written']=time.monotonic()
  except (OSError,ssl.SSLError):
   if retry_timing:retry_timing['response_write_failed']=time.monotonic()
class TLSServer(socketserver.ThreadingMixIn,http.server.HTTPServer):
 daemon_threads=True
class Socks(socketserver.BaseRequestHandler):
 def handle(self):
  c=self.request;c.settimeout(20)
  accepted=time.monotonic()
  remote_port=None
  def recv(n):
   b=b''
   while len(b)<n:
    a=c.recv(n-len(b))
    if not a:raise OSError('EOF')
    b+=a
   return b
  try:
   v,n=recv(2);recv(n);c.sendall(b'\x05\x00')
   v,cmd,_,typ=recv(4)
   assert cmd==1
   if typ==3:host=recv(recv(1)[0]).decode()
   elif typ==1:host=socket.inet_ntop(socket.AF_INET,recv(4))
   else:raise OSError('Unexpected address family')
   port=struct.unpack('!H',recv(2))[0]
   if host=='cloudflare-dns.com':
    assert port==443
    c.sendall(b'\x05\x04\x00\x01'+b'\0'*6)
    return
   assert host in ('web-one.test','web-two.test','hb.pghb.app') and port==443,(host,port)
   with socket.create_connection(('127.0.0.1',19443),timeout=3)as remote:
    remote_port=remote.getsockname()[1]
    SOCKS_CONNECTIONS[remote_port]=accepted
    c.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
    while True:
     ready,_,_=select.select([c,remote],[],[],20)
     if not ready:break
     for src in ready:
      data=src.recv(65536)
      if not data:return
      (remote if src is c else c).sendall(data)
  except (OSError,AssertionError):pass
  finally:
   if remote_port is not None:SOCKS_CONNECTIONS.pop(remote_port,None)
class SOCKS(socketserver.ThreadingTCPServer):
 allow_reuse_address=True;daemon_threads=True
def accounts():
 password='isolated-fixture-password'
 hashed=run('openssl','passwd','-6','-salt','pgfixture',password).strip()
 for name,role,write in [('pgdenied','luci-base',False),('pgadmin','luci-app-proxy-guard',True),('pgreadonly','luci-app-proxy-guard',False)]:
  script="set rpcd.%s=login\nset rpcd.%s.username='%s'\nset rpcd.%s.password='%s'\nadd_list rpcd.%s.read='%s'\n"%(name,name,name,name,hashed,name,role)
  if write:script+="add_list rpcd.%s.write='%s'\n"%(name,role)
  script+='commit rpcd\n'
  subprocess.run(['uci','batch'],input=script,text=True,check=True)
 run('/etc/init.d/rpcd','reload')
 users={}
 for name in ('pgdenied','pgadmin','pgreadonly'):
  def login():
   try:
    reply=rpc('0'*32,'session','login',{'username':name,'password':password})
    return reply['result'][1]['ubus_rpc_session'] if reply.get('result',[1])[0]==0 else False
   except (OSError,ValueError):return False
  users[name]=wait(login,30)
 return users
def fast_heartbeat_boundary():
 # Real Mihomo listeners + native client adapter, not a mocked running API.
 cfg=Path('/etc/nikki/run/config.yaml');original=cfg.read_bytes();old=run('uci','export','nikki')
 assert not run('ip','-4','route','show','default').strip() and not run('ip','-6','route','show','default').strip()
 assert 'table inet nikki' not in run('nft','list','tables').splitlines()
 proc=None;installed=False
 log=Path('/mnt/pg-evidence/mihomo-fast.log').open('w')
 def fast():return json.loads(Path('/var/run/proxy-guard/fast.json').read_text())
 def launch():return subprocess.Popen(['/usr/bin/mihomo','-d','/etc/nikki/run','-f',str(cfg)],stdout=log,stderr=subprocess.STDOUT)
 try:
  subprocess.run(['uci','batch'],input="set nikki.config.core_only='0'\nset nikki.proxy.enabled='1'\nset nikki.proxy.tcp_mode='redirect'\nset nikki.proxy.udp_mode='tproxy'\ncommit nikki\n",text=True,check=True)
  cfg.write_text("mixed-port: 17890\nsocks-port: 17891\nredir-port: 17892\ntproxy-port: 17893\nallow-lan: true\nbind-address: '*'\nmode: direct\nlog-level: warning\nipv6: true\ndns:\n  enable: true\n  listen: 127.0.0.1:17894\n  nameserver: [127.0.0.1:15399]\nproxies: []\nrules: []\n")
  proc=launch();time.sleep(1);check(proc.poll() is None,'actual Mihomo core starts for service-monitor integration')
  apply({'check_mode':'public','proxy_client':'nikki','passwall_watch':'1','boot_guard':'1','passwall_log_watch':'0','fast_wait_enabled':'1','fast_wait_seconds':'6','fast_stable_enabled':'1','fast_stable_seconds':'60','public_hb_recover':'3'})
  # Nikki transparent mode requires a real dispatch from the protected interface.
  # This guest starts the packaged Mihomo by hand, without Nikki's init service.
  time.sleep(8)
  check(state()['enforcement']=='blocked' and fast()['holding'],
        'listeners and a working heartbeat cannot qualify an absent Nikki forwarding path')
  dispatch='''table inet nikki {
    chain lan_redirect {
      type nat hook prerouting priority dstnat; policy accept;
      iifname "hb-in" meta l4proto tcp counter redirect to :17892
    }
    chain lan_tproxy {
      type filter hook prerouting priority mangle; policy accept;
      iifname "hb-in" meta l4proto udp counter tproxy to :17893 meta mark set 0x196
    }
  }
'''
  subprocess.run(['nft','-f','-'],input=dispatch,text=True,check=True)
  installed=True
  run('ip','rule','add','fwmark','0x196','lookup','196')
  run('ip','route','add','local','default','dev','lo','table','196')
  run('ip','-6','rule','add','fwmark','0x196','lookup','196')
  run('ip','-6','route','add','local','default','dev','lo','table','196')
  wait(lambda:state()['enforcement']=='allowing',75)
  f=fast();hb=json.loads(Path('/var/run/proxy-guard/heartbeat.json').read_text())
  check(f['all_up'] and hb['successes']==3 and hb.get('fast_trip')==f['trip'],'boot wait and three heartbeat successes release with actual TCP UDP DNS services')
  run('ip','netns','exec','hblan','python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),'probe','4','tcp')
  rules=run('nft','list','table','inet','nikki')
  Path('/mnt/pg-evidence/nikki-dispatch.txt').write_text(rules)
  check(any('redirect to :17892' in l and 'counter packets 0 ' not in l for l in rules.splitlines()),
        'the healthy private client traverses the actual Mihomo TCP redirect')
  mode['public']='deny'
  def delay_and_blocked():
   if fast().get('phase')!='delay':return False
   view=state()
   return view['enforcement']=='blocked' and view['fast_watch']['holding']
  wait(delay_and_blocked,30)
  check(True,'official HTTPS failure in sensitive mode re-enters blocking wait')
  p=subprocess.run(['ip','netns','exec','hblan','python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),'probe','4','tcp'])
  check(p.returncode!=0,'sensitive heartbeat fault blocks actual client TCP traffic')
  mode['public']='good';wait(lambda:state()['enforcement']=='allowing',75)
  check(True,'pending heartbeat recovery does not repeatedly restart blocking wait')
  ready=ROOT/'fw4-lock-ready';ready.unlink(missing_ok=True)
  gate_lock=subprocess.Popen(['ucode','-e',"import {open} from 'fs';let h=open('/var/run/fw4.lock','a');h.lock('x');let r=open('/tmp/hb-acceptance/fw4-lock-ready','w');r.write('1');r.close();sleep(18000);"])
  try:
   wait(ready.exists,7)
   def lease_expired():
    v=json.loads(run('nft','-j','list','set','inet','proxy_guard','service_ifaces'))
    return fast().get('gate_ok') is False and any(not e['set'].get('elem') for e in v['nftables'] if 'set' in e)
   wait(lease_expired,14)
   snap=state()
   check(snap['enforcement']=='blocked' and snap['fast_watch']['gate_ok'] is False,
         'verified kernel block is reported even when fw4 lock delays the watcher')
   p=subprocess.run(['ip','netns','exec','hblan','python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),'probe','4','tcp'])
   check(p.returncode!=0,'expired kernel permit rejects real TCP packets under lock contention')
  finally:
   gate_lock.terminate();gate_lock.wait(timeout=10)
  wait(lambda:state()['enforcement']=='allowing',75)
  proc.terminate();proc.wait(timeout=10)
  wait(lambda:state()['enforcement']=='blocked',15)
  check(True,'real proxy-core exit still blocks independently of a successful heartbeat endpoint')
  proc=launch();wait(lambda:state()['enforcement']=='allowing',75)
  f=fast();hb=json.loads(Path('/var/run/proxy-guard/heartbeat.json').read_text())
  check(hb.get('fast_trip')==f['trip'] and hb['successes']==3,'restarted core requires new incident-bound heartbeat confirmations')
 finally:
  mode['public']='good'
  apply({'passwall_watch':'0','boot_guard':'0','public_hb_recover':'2'})
  if proc and proc.poll() is None:proc.terminate();proc.wait(timeout=10)
  if installed:
   run('nft','delete','table','inet','nikki')
   for family in ('-4','-6'):
    run('ip',family,'rule','del','fwmark','0x196','lookup','196',check=False)
    run('ip',family,'route','del','local','default','dev','lo','table','196',check=False)
  log.close();cfg.write_bytes(original)
  subprocess.run(['uci','import','nikki'],input=old,text=True,check=True);run('uci','commit','nikki')
def mode_switches(reader, denied):
 def allowing():return state()['enforcement']=='allowing'
 def blocked():return state()['enforcement']=='blocked'
 def exit_state(outcome):
  value=state()
  return value if value.get('exit_check',{}).get('outcome')==outcome else False
 def paths(after=0):return [path for _,path in COUNTS[after:]]
 def full_calls():return [entry for entry in PGHB_CALLS if entry[1]=='/f']
 def traffic():
  return subprocess.run(['ip','netns','exec','hblan','python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),
                         'probe','4','tcp'],stdout=subprocess.DEVNULL).returncode==0

 common={'public_hb_url':'https://ignored.test/','public_hb_interval':'2','public_hb_timeout':'3',
         'public_hb_fail':'2','public_hb_recover':'2','api_enabled':'1','diagnostics_enabled':'1',
         'diagnostics_interval':'10','diagnostics_ttl':'30',
         'cf_event_check':'1','cf_event_source':'trace','cf_event_public_path':'full'}
 apply(dict(common,check_mode='public',exit_check='0'))
 wait(allowing,45)
 check(not full_calls() and '/cdn-cgi/trace' not in paths() and 'cf_event' not in state(),
       'boot and recovery ignore stale Cloudflare settings without reaching /f or Trace')
 check(state().get('observed_exit4')=='203.0.113.7','official status can show the observed IPv4 with verification disabled')
 check(all(n is None for _,path,n,_ in PGHB_CALLS if path=='/'),'routine official HTTPS never sends a nonce')

 detail=call(reader,'status')
 check('diagnostics' not in detail and detail['public_observation']['metadata']==BASIC_METADATA,
       'status returns basic heartbeat metadata without detailed diagnostic headers')
 check(not detail['public_observation']['stale'] and detail['public_observation']['source']=='https://hb.pghb.app/',
       'detailed observation reports freshness and source')
 for candidate in (None,denied,'00000000-0000-4000-8000-000000000000'):
  code,result=http_api(candidate,'diagnostics')
  check(code==401 and 'uuid' not in result,'unauthorized diagnostic request rejected')
 for _ in range(3):state();call(reader,'status')
 check(not full_calls(),'regular state queries send no /f request')

 mode['diagnostic']='wrong_nonce'
 first_start=time.monotonic()
 code,response=http_api(reader,'diagnostics')
 done=time.monotonic()
 snap=response['diagnostics']
 check(code==502 and response['uuid']==reader and snap['nonce_verified'] is False and not snap.get('headers'),
       'wrong nonce returns an error and no diagnostic headers')
 # Issue the second request inside the configured cooldown. A live status
 # lookup or an actual TCP transfer may consume its entire window on TCG.
 code,response=http_api(reader,'diagnostics')
 with Path('/mnt/pg-evidence/diagnostic-cooldown.jsonl').open('a') as record:
  record.write(json.dumps({'first_started_uptime':first_start,'first_finished_uptime':done,
   'second_finished_uptime':time.monotonic(),'second_http':code,'retry_after':response.get('retry_after'),
   'upstream_requests':len(full_calls())})+'\n')
 check(code==429 and response['retry_after']>0 and response['uuid']==reader,'diagnostic cooldown returned in the same response')
 check(allowing() and traffic(),'wrong nonce does not change the real firewall verdict')
 check(len(full_calls())==1,'one diagnostic request makes exactly one upstream request')
 time.sleep(response['retry_after']+.2)
 mode['diagnostic']='timeout'
 probes=sum(path=='/' for path in paths())
 code,response=http_api(reader,'diagnostics')
 check(code==504 and response['diagnostics']['curl_code']==28 and allowing() and traffic(),'diagnostic timeout returns 504 and preserves traffic')
 wait(lambda:sum(path=='/' for path in paths())>probes,12)
 check(True,'diagnostics do not pause official HTTPS monitoring')
 time.sleep(10.2)
 mode['diagnostic']='good'
 code,response=http_api(reader,'diagnostics')
 snap=response['diagnostics']
 headers={row['name'].lower():row['value'] for row in snap['headers']}
 check(code==200 and response['uuid']==reader and snap['nonce_verified'] and headers['x-pghb-client-tcp']=='false'
       and headers['x-pghb-metro-code']=='001' and
       [row['value'] for row in snap['headers'] if row['name'].lower()=='x-pghb-future']==['second  value','<b>literal</b>'],
       'one authenticated HTTPS request returns raw diagnostic header values and duplicates')
 check('metadata' not in snap and 'must-not-copy' not in json.dumps(snap),'diagnostics expose only PGHB response headers')
 log=run('ubus','-S','call','proxy_guard','logs')
 check('tls_hello_bytes' not in log and 'must-not-copy' not in log and
       DETAIL_METADATA['request_id'] not in log and reader not in log,
       'non-administrative log response omits UUID and detailed response headers')
 if os.getenv('PG_TEST_UUID_ONLY'):return
 return exit_provider_cases()

def exit_provider_cases():
 def allowing():return state()['enforcement']=='allowing'
 def blocked():return state()['enforcement']=='blocked'
 def exit_state(outcome):
  value=state()
  return value if value.get('exit_check',{}).get('outcome')==outcome else False
 def paths(after=0):return [path for _,path in COUNTS[after:]]
 def full_calls():return [entry for entry in PGHB_CALLS if entry[1]=='/f']
 def traffic():
  return subprocess.run(['ip','netns','exec','hblan','python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),
                         'probe','4','tcp'],stdout=subprocess.DEVNULL).returncode==0
 full_count=len(full_calls())
 before=len(COUNTS)
 apply({'exit_check':'1','expected_exit4':'203.0.113.7','public_hb_interval':'4','public_hb_fail':'3'})
 healthy=wait(lambda:allowing() and exit_state('match'),40)
 check(set(paths(before))=={'/'} and healthy['heartbeat']['successes']==2,
       'default exit source reuses official connectivity without IP-service or diagnostic calls')
 mode['public']='wrong_ip'
 first=wait(lambda:(lambda s:s if s and s['heartbeat'].get('last_ok') is False else False)(exit_state('mismatch')),20)
 check(first['heartbeat'].get('connectivity_ok') is True and
       healthy['heartbeat']['last_success_uptime']<=first['heartbeat']['last_success_uptime']<first['heartbeat']['checked_uptime'],
       'the wrong exit is an actual HTTPS response and does not extend the last success')
 check(first['heartbeat']['failures']<3 and first['heartbeat']['allowed'] is False,
       'an explicitly wrong IPv4 revokes authorization before the ordinary timeout threshold')
 wait(blocked,20)
 check(not traffic(),'explicit wrong official exit blocks actual traffic')
 mode['public']='good'
 wait(lambda:allowing() and exit_state('match'),35)
 check(state()['heartbeat']['successes']==2 and traffic(),'official recovery requires consecutive valid checks')
 mode['public']='newline';wait(blocked,24)
 check(True,'official HTTPS rejects a trailing newline')
 mode['public']='good';wait(allowing,32)

 before=len(COUNTS)
 apply({'check_mode':'web','interval':'5','fail_threshold':'2','recover_threshold':'2'})
 wait(lambda:allowing() and state()['check_mode']=='web' and exit_state('match'),42)
 check({'/generate_204','/'}<=set(paths(before)) and not {'/f','/ip','/backup'}&set(paths(before)),
       'website checks can use the official endpoint only for optional IPv4')
 mode['web-one']='deny'
 wait(lambda:(lambda v:v['last_probe_ok'] and any(not p['ok'] for p in v['probes']))(state()),22)
 check(allowing() and traffic(),'one of two third-party website targets can fail without blocking')
 mode['web-two']='deny';wait(blocked,25)
 check(not traffic(),'consecutive third-party website failures block actual TCP')
 mode['web-one']='good';mode['web-two']='good';wait(allowing,30)
 check(state()['successes']==2 and traffic(),'third-party HTTPS restores after two successful rounds')

 apply({'exit_provider':'text','exit_url':'https://web-one.test/ip','exit_fallback_url':'https://web-one.test/backup','timeout':'2'})
 wait(lambda:allowing() and exit_state('match'),35)
 # Reconfiguration can overlap the last request of the previous policy.
 # Sample a complete, already active round rather than the commit window.
 before=len(COUNTS)
 wait(lambda:'/ip' in paths(before),22)
 check('/backup' not in paths(before) and '/' not in paths(before),
       'third-party exit source tries its primary before considering its backup')
 before=len(COUNTS);mode['primary_ip']='timeout'
 wait(lambda:(lambda v:v and v['exit_check'].get('via'))(exit_state('match')),22)
 check('/backup' in paths(before) and allowing(),'primary timeout uses the backup through SOCKS')
 mode['backup_ip']='timeout'
 both=wait(lambda:exit_state('timeout'),25)
 check(both['enforcement']=='allowing' and both['exit_check'].get('ok') is None and traffic(),
       'two IP timeouts alone do not block healthy website traffic')
 mode['primary_ip']='wrong_ip';before=len(COUNTS)
 wait(lambda:blocked() and exit_state('mismatch'),25)
 check('/backup' not in paths(before)[paths(before).index('/ip')+1:] and not traffic(),
       'explicit wrong IPv4 blocks without trying the backup')
 mode['primary_ip']='timeout'
 wait(lambda:exit_state('timeout'),25)
 check(blocked() and state()['exit_check']['mismatch_pending'] and not traffic(),
       'two timeouts cannot clear a confirmed IPv4 mismatch')
 mode['primary_ip']='good';mode['backup_ip']='good'
 wait(lambda:allowing() and exit_state('match'),30)
 check(not state()['exit_check']['mismatch_pending'] and traffic(),'matching IPv4 clears the mismatch and restores traffic')
 check(len(full_calls())==full_count and '/cdn-cgi/trace' not in paths(),
       'neither HTTPS mode nor IP fallback automatically requests /f or Trace')

 apply({'check_mode':'public','public_hb_interval':'2','exit_provider':'text'})
 wait(lambda:allowing() and state()['check_mode']=='public' and exit_state('match'),40)
 before=len(COUNTS)
 wait(lambda:{'/','/ip'}<=set(paths(before)),22)
 check('/generate_204' not in paths(before),
       'official HTTPS supports a separately selected third-party IP source')
 apply({'exit_check':'0','exit_provider':'public'})
 wait(lambda:allowing() and not state().get('exit_check',{}).get('enabled'),30)
def latest_changes(users,private_flow):
 admin=users['pgadmin']
 scope=('4','tcp','hblan','232')
 snapshot=Path('/var/run/proxy-guard/api-requests.json')
 config=Path('/etc/config/proxy_guard')
 def allowing():return state()['enforcement']=='allowing'
 def blocked():return state()['enforcement']=='blocked'
 def details():return call(wait(uuid_value,15),'status')
 def preview(draft,token=admin):
  return rpc(token,'proxy_guard','test_proxy',{'draft':json.dumps(draft)})
 def response(reply):
  assert reply.get('result',[1])[0]==0,reply
  return reply['result'][1]
 apply({'api_enabled':'1','api_max_seconds':'120','public_hb_interval':'4',
        'public_hb_fail':'2','public_hb_recover':'2','diagnostics_enabled':'0'})
 wait(allowing,40)
 one=wait(uuid_value,15)
 check(private_flow(*scope),'test client is online before diagnostics or preview')
 draft={'check_mode':'public','socks_port':'19080','passwall_watch':'0','client_auto_ports':'0',
        'public_hb_timeout':'2','exit_check':'1','expected_exit4':'203.0.113.7'}
 before=config.read_bytes()
 n_full=sum(path=='/f' for _,path in COUNTS)
 for sid in ['0'*32,users['pgreadonly'],users['pgdenied']]:
  check(is_error(preview(draft,sid)),'preview requires the LuCI write permission')
 value=response(preview(draft))
 check(value['ok'] and value['connectivity_ok'] and value['exit_check']['outcome']=='match',
       'authenticated preview uses real SOCKS, TLS and the expected IPv4')
 value=response(preview(dict(draft,socks_port='19081')))
 check(value['ok'] and not value['connectivity_ok'] and value['checks'][0]['curl_code']!=0,
       'preview uses the unsaved loopback SOCKS port')
 check(is_error(preview(dict(draft,socks_port='invalid'))),'preview validates draft settings')
 shared=dict(draft,check_mode='web',targets=['https://web-one.test/ip|200','https://web-two.test/generate_204|204'],min_success='2',
             timeout='3',exit_provider='text',exit_url='https://web-one.test/ip',
             exit_fallback_url='https://web-one.test/backup')
 mode['primary_ip']='timeout'
 value=response(preview(shared))
 mode['primary_ip']='good'
 check(value['ok'] and value['connectivity_ok'] and value['exit_check']['outcome']=='match' and
       value['checks'][0].get('via')=='web-one.test',
       'preview shares the same timeout fallback when the website is also the IP target')
 check(config.read_bytes()==before and allowing() and private_flow(*scope) and
       sum(path=='/f' for _,path in COUNTS)==n_full,
       'preview does not save, change enforcement, or request full diagnostics')

 def samples(stop,seen):
  while not stop.is_set():
   seen.append(private_flow(*scope))
   stop.wait(.25)
 stop=threading.Event();seen=[]
 worker=threading.Thread(target=samples,args=(stop,seen),daemon=True);worker.start()
 time.sleep(.5)
 try:apply({'diagnostics_enabled':'1','diagnostics_interval':'10','diagnostics_ttl':'30'})
 finally:stop.set();worker.join(timeout=5)
 check(len(seen)>=2 and all(seen) and allowing(),'saving diagnostic settings preserves live protected traffic')
 a=call(one,'request_block',{'seconds':65,'request_id':'diag-keeps-deadline'})
 check(a['ok'] and a['effective'] and blocked() and not private_flow(*scope),
       'authenticated timed request reaches the kernel')
 before_request=json.loads(snapshot.read_text())['items'][0]
 expected_deadline=before_request['until_uptime']
 started=time.monotonic()
 apply({'diagnostics_interval':'12','diagnostics_ttl':'35'})
 after=json.loads(snapshot.read_text()).get('items',[])
 state_after=state()
 still_closed=not private_flow(*scope)
 checked=time.monotonic()
 with Path('/mnt/pg-evidence/diag-api-deadline.jsonl').open('a') as evidence:
  evidence.write(json.dumps({'apply_started_uptime':started,'verified_uptime':checked,
   'original_deadline':expected_deadline,'current_deadline':after[0].get('until_uptime') if after else None,
   'block_reasons':state_after.get('block_reasons'),'enforcement':state_after.get('enforcement'),
   'wire_blocked':still_closed})+'\n')
 check(checked<expected_deadline and len(after)==1 and expected_deadline==after[0].get('until_uptime')
       and 'api' in state_after.get('block_reasons',[]) and state_after.get('enforcement')=='blocked' and still_closed,
       'diagnostic settings preserve the active block and its original deadline')
 wait(lambda:time.monotonic()>=expected_deadline and allowing(),max(12,expected_deadline-time.monotonic()+25))
 check(private_flow(*scope) and not call(one,'status')['api']['count'],'the same block expires automatically')

 mode['public']='deny'
 first=wait(lambda:(lambda s:s if s.get('failure_progress',{}).get('count')==1 else None)(state()),18)
 check(first['failure_progress']['threshold']==2 and first['enforcement']=='allowing',
       'first failed official sample is reported while the kernel still allows')
 wait(blocked,20)
 check('connectivity' in state()['block_reasons'] and not private_flow(*scope),
       'a second failed sample blocks actual traffic and reports connectivity')
 mode['public']='good';wait(allowing,30)

 now=time.time()
 fmt=lambda t:time.strftime('%H:%M:%S',time.gmtime(t))
 apply({'schedule_enabled':'1','schedule_start':fmt(now-180),'schedule_end':fmt(now+180),
        'schedule_repeat':'daily','schedule_utc_offset':'+00:00'})
 wait(lambda:'schedule' in state().get('block_reasons',[]),12)
 a=call(one,'request_block',{'seconds':30,'request_id':'schedule-and-api'})
 check(a['ok'] and {'schedule','api'}<=set(call(one,'status')['block_reasons']),
       'schedule and API blocks appear together in the live API')
 call(one,'cancel_block',{'request_id':'schedule-and-api'})
 check('api' not in state()['block_reasons'] and 'schedule' in state()['block_reasons'] and
       not private_flow(*scope),'withdrawing an API request leaves the schedule enforced')
 apply({'schedule_enabled':'0','exit_check':'1','expected_exit4':'203.0.113.7'})
 wait(allowing,45)
 for kind,reason in [('no_ip','missing_ip'),('invalid_ip','invalid_ip'),('ipv6_only','ipv6_only')]:
  mode['public']=kind
  sample=wait(lambda:(lambda s:s if s.get('exit_check',{}).get('reason')==reason else None)(details()),18)
  check(sample['exit_check']['outcome']=='unavailable','official response distinguishes '+reason)
  if kind=='invalid_ip':
   check('ip' not in sample['public_observation']['metadata'],'invalid IP stays out of authorized metadata')
  wait(blocked,18)
 mode['public']='good'
 wait(allowing,35)
 check(private_flow(*scope) and state()['exit_check']['outcome']=='match','matching IPv4 restores protected traffic')

def stability_case(case,private_flow,traffic_cases):
 global ONE_TIMEOUT,INJECTED_TIMEOUT_AT,RETRY_RESPONSE_DELAY,RETRY_DELAY_FROM_SOCKS
 export=Path('/mnt/pg-evidence')
 runtime=Path('/var/run/proxy-guard')
 def runtime_json(name):return json.loads((runtime/name).read_text())
 def sample(label):
  snapshot=state()
  with (export/'status-samples.jsonl').open('a') as file:
   file.write(json.dumps({'label':label,'observed_uptime':time.monotonic(),'status':snapshot})+'\n')
  return snapshot
 def until(pred,label,seconds=40):
  value=wait(lambda: (s if pred(s) else False) if (s:=sample(label)) else False,seconds)
  check(True,label)
  return value
 def streams(wanted,label,verify=True):
  begin=time.monotonic()
  grouped={}
  for family,proto,namespace,dest in traffic_cases:
   grouped.setdefault(namespace,[]).append([family,proto,dest])
  for ns,rows in grouped.items():
   process=FLOW_PROCESSES[ns]
   process.stdin.write(json.dumps(rows)+'\n');process.stdin.flush()
  observations={}
  for ns,rows in grouped.items():
   process=FLOW_PROCESSES[ns]
   ready,_,_=select.select([process.stdout],[],[],7)
   assert ready,(ns,'forwarding worker did not respond')
   outputs=json.loads(process.stdout.readline())
   observations.update({str((family,proto,ns,dest)):value for (family,proto,dest),value in zip(rows,outputs)})
  retain('wire-samples.jsonl',{'started':begin,'finished':time.monotonic(),'expected':wanted,'observed':observations})
  valid=len(observations)==len(traffic_cases) and all(value is wanted for value in observations.values())
  if verify:check(valid,label+' '+str(observations))
  return valid
 def allowing(s):return s.get('enforcement')=='allowing'
 def times():
  return json.loads(run('nft','-j','list','set','inet','proxy_guard','healthy_times'))
 def table():
  return json.loads(run('nft','-a','-j','list','table','inet','proxy_guard'))['nftables']
 def policy():
  return runtime_json('firewall.json')
 def retain(name,s):
  with (export/name).open('a') as file:file.write(json.dumps(s)+'\n')
 def timing():
  return time.monotonic(),time.time()
 def clock(value):
  parsed=time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime(value))
  run('date','-u','-s',parsed)
  retain('clock.jsonl',{'target':parsed,'observed':timing()})
 if case=='logs':
  apply({'debug':'1'})
  until(allowing,'debug mode starts with verified healthy traffic')
  debug_path=runtime/'checks.jsonl'
  debug_deadline=time.monotonic()+16
  matching=[]
  while time.monotonic()<debug_deadline:
   detail=[json.loads(line) for line in debug_path.read_text().split('\n')[:-1]] if debug_path.is_file() else []
   matching=[row for row in detail if 'hb.pghb.app: curl=0, HTTP=200' in row.get('message','')
             and row.get('details',{}).get('probe_ok') is True and row['details'].get('heartbeat_uptime')]
   if matching:break
   time.sleep(0.3)
  check(matching,'official HTTPS log details contain real HTTP and curl results with the matching probe identifier')
  retain('official-probe-detail.jsonl',matching[-1])
  warnings={'events','heartbeat-events','checks'}
  for name in warnings:
   path=runtime/(name+'.jsonl')
   path.unlink(missing_ok=True);path.mkdir();(path/'occupied').touch()
  first=sample('before log errors')
  old=first['heartbeat']['checked_uptime']
  # The synchronous clear operation can lose the lock to a real probe. Retry
  # a busy RPC until it reaches the actual unlink failure, recording both.
  deadline=time.monotonic()+35
  cleared={}
  while time.monotonic()<deadline:
   requested=time.monotonic()
   cleared=json.loads(run('ubus','-S','call','proxy_guard','clear_logs','{}',check=False) or '{}')
   retain('log-clear-attempts.jsonl',{'started_uptime':requested,'completed_uptime':time.monotonic(),'result':cleared})
   if cleared.get('error')=='日志清空失败':break
   check(cleared.get('ok') is False and '本次操作未执行' in cleared.get('error',''),
         'clear RPC contention is reported before performing any mutation')
   time.sleep(.25)
  check(cleared.get('ok') is False and cleared.get('error')=='日志清空失败',
        'clear RPC reached the independent log removal failure')
  after_clear=until(lambda a:allowing(a) and a['heartbeat']['checked_uptime']>old,
                    'valid probes keep forwarding past the clear failure')
  old=after_clear['heartbeat']['checked_uptime']
  mode['public']='malformed'
  until(lambda a:a.get('enforcement')=='blocked','true unhealthy response still blocks with logs unwritable')
  mode['public']='good'
  until(lambda a:allowing(a) and a['heartbeat']['checked_uptime']>old,'official probes continue past unwritable logs')
  streams(True,'IPv4/IPv6 TCP/UDP forwarding survives log faults after valid recovery')
  rows=json.loads(run('ubus','-S','call','proxy_guard','logs','{}')).get('warnings') or []
  retain('log-warnings.jsonl',rows)
  check({'checks','heartbeat-events','clear-logs'}<=set(row['source'] for row in rows),'separate log writer and clear warnings are visible')
 elif case=='log_fifo':
  apply({'debug':'1','public_hb_interval':'3','resource_monitor':'1'})
  def sample_uptime(s):
   return ((s.get('supervision') or {}).get('resources') or {}).get('sample_uptime',0)
  first=until(lambda s:allowing(s) and sample_uptime(s)>0,
              'real traffic and the independent resource sampler start with logs writable')
  path=runtime/'checks.jsonl'
  path.unlink(missing_ok=True)
  os.mkfifo(path)
  try:
   logs=json.loads(run('ubus','-t','6','-S','call','proxy_guard','logs','{}'))
   check(isinstance(logs.get('entries'),list),'log diagnostics return while a journal file is a pipe')
   fresh=until(lambda a:allowing(a) and a.get('last_probe_id',0)>first.get('last_probe_id',0)+1,
               'real probes continue while the regular journal is unavailable',40)
   check(fresh['last_success_at']>=first['last_success_at'],'last success advances after the ordinary log failure')
   until(lambda s:sample_uptime(s)>sample_uptime(first),
         'the independent watchdog continues resource sampling without opening the journal pipe',30)
   streams(True,'healthy IPv4/IPv6 TCP/UDP remains live through the log fault')
   local=json.loads(run('ubus','-t','6','-S','call','proxy_guard','logs','{}'))
   check('checks' in {row['source'] for row in local.get('warnings',[])},'log status reports the failed write')
  finally:path.unlink(missing_ok=True)
 elif case=='log_rotation':
  apply({'debug':'1','log_kib':'16','public_hb_interval':'6'})
  first=until(allowing,'healthy probes establish the permit before the rotation fault')
  journal=runtime/'checks.jsonl'
  archive=runtime/'checks.jsonl.1'
  warning=runtime/'log-warning-checks.json'
  with open('/var/lock/proxy-guard.lock','a') as main_lock, open('/var/lock/proxy-guard-heartbeat.lock','a') as probe_lock:
   fcntl.flock(main_lock,fcntl.LOCK_EX)
   try:
    fcntl.flock(probe_lock,fcntl.LOCK_EX)
    try:
     archive.unlink(missing_ok=True)
     warning.unlink(missing_ok=True)
     archive.mkdir()
     (archive/'fixture-marker').touch()
     journal.write_bytes(b'\n'*(16*1024+1))
     identity=journal.stat().st_ino
    finally:fcntl.flock(probe_lock,fcntl.LOCK_UN)
   finally:fcntl.flock(main_lock,fcntl.LOCK_UN)
  try:
   until(lambda a:allowing(a) and warning.is_file() and
         a['heartbeat']['checked_uptime']>first['heartbeat']['checked_uptime'],
         'the official probe advances and the permit stays effective despite a failed journal rotation',40)
   check(journal.stat().st_ino==identity and (archive/'fixture-marker').is_file(),
         'the original journal and occupied rotation destination remain after the native failure')
   captured=json.loads(warning.read_text())
   retain('log-rotation-warning.jsonl',captured)
   check(captured.get('source')=='checks' and captured.get('operation')=='append',
         'the failed rotation has an independent log I/O warning')
   streams(True,'real IPv4 and IPv6 TCP and UDP continue past the failed rotation')
  finally:
   (archive/'fixture-marker').unlink()
   archive.rmdir()
  until(lambda a:allowing(a) and not warning.exists(),
        'ordinary logging recovers on a later write while the healthy permit remains effective',35)
 elif case=='timeout':
  warmup=int(os.environ.get('PG_TEST_INITIAL_STABILIZATION','0'))
  if warmup:
   assert 0<warmup<=120
   time.sleep(warmup)
  RETRY_RESPONSE_DELAY=float(os.environ.get('PG_TEST_RETRY_RESPONSE_DELAY','0'))
  RETRY_DELAY_FROM_SOCKS=float(os.environ.get('PG_TEST_RETRY_FROM_SOCKS','0'))
  assert 0<=RETRY_RESPONSE_DELAY<3 and 0<=RETRY_DELAY_FROM_SOCKS<3
  assert not (RETRY_RESPONSE_DELAY and RETRY_DELAY_FROM_SOCKS)
  apply({'exit_check':'1','expected_exit4':'203.0.113.7','public_hb_timeout':os.environ.get('PG_TEST_TIMEOUT_OPTION','3'),'public_hb_fail':'3','public_hb_recover':'1','public_hb_interval':'4'})
  first=until(lambda a:allowing(a) and a.get('exit_check',{}).get('outcome')=='match','confirmed egress through the one official SOCKS path')
  streams(True,'verified starting traffic')
  before=first['heartbeat']['last_success_uptime']
  stop=threading.Event()
  observations=[]
  def during_recheck():
   while not stop.is_set():
    observations.append(streams(True,'run during official recheck',verify=False))
    stop.wait(.18)
  with concurrent.futures.ThreadPoolExecutor(max_workers=1) as traffic:
   attempts=traffic.submit(during_recheck)
   try:
    INJECTED_TIMEOUT_AT=None
    ONE_TIMEOUT=True
    def verified_recheck(a):
     hb=a.get('heartbeat',{})
     return INJECTED_TIMEOUT_AT is not None and hb.get('last_success_uptime',0)>before and (
       hb.get('started_uptime',float('inf'))<=INJECTED_TIMEOUT_AT<=hb.get('checked_uptime',0)) and (
       hb.get('retry') or {}).get('ok') is True
    data=until(verified_recheck,'the injected transport timeout is rechecked once through local SOCKS')
    retain('timeout-injection.jsonl',{'received_uptime':INJECTED_TIMEOUT_AT,
          'retry_response_delay':RETRY_RESPONSE_DELAY,'retry_delay_from_socks':RETRY_DELAY_FROM_SOCKS,
          'heartbeat':data['heartbeat']})
    if RETRY_DELAY_FROM_SOCKS:
     timings=data['heartbeat']['retry'].get('timings') or data['heartbeat'].get('timings') or {}
     check(timings.get('first_http_byte_ms',0)>2000,
           'verified second response arrives beyond the former two-second total request limit')
    if os.getenv('PG_TEST_RETRY_TIMINGS')=='1':
     heart=data['heartbeat']
     check(heart.get('timings') and heart['retry'].get('timings')==heart['timings'] and
           heart['retry'].get('initial_timings') is not None,
           'native JSON keeps initial, retry and final timing objects independently')
    check(data['heartbeat']['retry']['initial_curl']==28 and data['heartbeat']['allowed'] and data['heartbeat']['last_success_uptime']>before,
          'successful retry maintains the live permit and supplies new evidence')
    time.sleep(.75)
   finally:
    stop.set()
    attempts.result(timeout=12)
    if RETRY_TIMINGS:retain('timeout-retry-fixture-timings.jsonl',RETRY_TIMINGS)
  check(len(observations)>=3 and all(observations),
        'IPv4/IPv6 TCP/UDP in both directions stays live before, during and after same-SOCKS recheck')
  streams(True,'single timeout with same-SOCKS success keeps traffic flowing')
  mode['public']='wrong_ip'
  wrong=until(lambda a:a.get('exit_check',{}).get('outcome')=='mismatch' and a.get('enforcement')=='blocked','explicit IPv4 mismatch blocks before ordinary failure threshold')
  check(wrong['heartbeat']['failures']<3 and wrong['exit_check']['observed']=='203.0.113.8','mismatch is distinct from a transport timeout')
  if os.getenv('PG_TEST_EVENT_CLASSIFICATION')=='1':
   def mismatch_event():
    log=runtime/'heartbeat-events.jsonl'
    if not log.is_file():return False
    for line in log.read_text().splitlines():
     row=json.loads(line)
     detail=row.get('details',{})
     if detail.get('exit_outcome')=='mismatch' and detail.get('probe_uptime')==wrong['heartbeat']['checked_uptime']:
      return row
    return False
   row=wait(mismatch_event,20)
   retain('exit-mismatch-event.jsonl',row)
   check(row['message']=='出口 IPv4 与预期不符' and row['details']['connectivity_ok'] is True and row['details']['http_code']==200,
         'published mismatch event records that the actual HTTPS request succeeded')
  event_rows=[json.loads(line) for line in (runtime/'heartbeat-events.jsonl').read_text().splitlines()]
  mismatch=next(row for row in reversed(event_rows) if (row.get('details') or {}).get('exit_outcome')=='mismatch')
  write=mismatch['details'].get('lease_write') or {}
  if write.get('result')=='revoked':
   check(mismatch['details'].get('permit_seconds')==0,
         'a committed heartbeat revocation reports zero kernel permit time in its event')
  streams(False,'known wrong exit blocks both families and transport protocols in both directions')
  evidence=sample('after mismatch traffic')
  check(any(row['reason']=='official_https' and row['packets']>0 for rows in evidence['permit']['counters'].values() for row in rows),
        'live permit diagnostics show the matching rule counters')
  mode['public']='timeout'
  fail=until(lambda a:a.get('heartbeat',{}).get('curl_code')==28,'unobserved IPv4 is classified as timeout')
  check(fail['exit_check']['mismatch_pending'] and not fail['heartbeat']['allowed'] and
        fail['heartbeat']['last_success_uptime']==wrong['heartbeat']['last_success_uptime'],
        'expired/unmatched observation cannot extend the prior success')
  mode['public']='good';until(allowing,'matching IPv4 restores after the bad-exit hold')
  streams(True,'traffic restored after new matching evidence')
 elif case=='interval':
  apply({'check_mode':'web','interval':'5','timeout':'2'})
  s=until(allowing,'third-party HTTPS through private SOCKS starts forwarding')
  before=policy();handle=next(x['table']['handle'] for x in table() if 'table' in x)
  cid=(runtime/'control-generation').read_text()
  if (runtime/'daemon.pid').exists():pid=(runtime/'daemon.pid').read_text()
  run('uci','set','proxy_guard.main.interval=24')
  origin=sample('uncommitted interval')
  check(origin['enforcement']=='allowing' and policy()['epoch']==before['epoch'],
        'an uncommitted UCI interval draft leaves the installed kernel policy unchanged')
  run('uci','revert','proxy_guard')
  apply({'interval':'12'})
  next_status=until(lambda a:allowing(a) and a.get('probe_waiting')=='interval','live cadence change keeps forwarding and reports the interval wait')
  check(next_status.get('last_probe_id',0)>=s.get('last_probe_id',0) and
        policy()['epoch']==before['epoch'] and (runtime/'control-generation').read_text()==cid and
        next(x['table']['handle'] for x in table() if 'table' in x)==handle,
        'interval-only apply retains detector state, policy generation and rule handles')
  if (runtime/'daemon.pid').exists():check((runtime/'daemon.pid').read_text()==pid,'the same main detector process remains running')
  streams(True,'no new startup grace and actual traffic still forwarded')
 elif case=='api_uuid_rotate':
  users=accounts()
  def rotate(sid,current):
   return rpc(sid,'proxy_guard','api_rotate_uuid',{'uuid':current})
  check(is_error(rotate(users['pgadmin'],'00000000-0000-4000-8000-000000000000')) and not API_UUID.exists(),
        'credential replacement requires the configured API to be enabled')
  apply({'api_enabled':'1','api_max_seconds':'180','public_hb_interval':'10','public_hb_recover':'1'})
  until(allowing,'verified health gates before UUID replacement')
  old=wait(uuid_value,18)
  check(is_error(rotate('0'*32,old)) and is_error(rotate(users['pgreadonly'],old)) and uuid_value()==old,
        'anonymous and read-only LuCI callers cannot replace a known UUID')
  config=Path('/etc/config/proxy_guard').read_bytes()
  instance=policy()['instance']
  request='request-before-uuid-replacement'
  created=call(old,'request_block',{'seconds':120,'request_id':request})
  check(created.get('ok') and created.get('effective'),'old credential creates a real timed block')
  before=runtime_json('api-requests.json')['items'][0]
  replaced=rotate(users['pgadmin'],old)
  check(not is_error(replaced),'LuCI write permission allows immediate UUID replacement')
  new=replaced['result'][1]['uuid']
  check(new!=old and uuid_value()==new and API_UUID.stat().st_mode&0o777==0o600,
        'replacement returns a fresh persisted UUID with private permissions')
  check(http_api(old)[0]==401 and http_api(old,'cancel',{'request_id':request})[0]==401,
        'old UUID immediately loses both status and mutation access')
  check(is_error(rotate(users['pgadmin'],old)) and uuid_value()==new,
        'a repeated request from an older page cannot replace the new UUID')
  code,visible=http_api(new)
  check(code==200 and visible.get('ok') and visible['requests'][0]['request_id']==request,
        'replacement inherits its active request and can read native API status')
  after=runtime_json('api-requests.json')['items'][0]
  check(before==after and config==Path('/etc/config/proxy_guard').read_bytes() and instance==policy()['instance'],
        'replacement preserves the request deadline, committed configuration and rule instance')
  streams(False,'active timed block continues to stop actual IPv4/IPv6 TCP and UDP')
  check(call(new,'cancel_block',{'request_id':request}).get('cancelled'),
        'replacement can cancel the existing request')
  until(allowing,'healthy access resumes after withdrawing the timed request')
  streams(True,'actual IPv4/IPv6 TCP and UDP return after withdrawal')
 elif case=='status_cache':
  apply({'public_hb_interval':'10','public_hb_timeout':'4','public_hb_recover':'1'})
  until(allowing,'a live kernel permit exists before the UI status check')
  streams(True,'IPv4/IPv6 TCP/UDP flows pass before removing the test permit')
  def display(payload):
   return json.loads(run('ubus','-S','call','proxy_guard','status',json.dumps(payload)))
  cache=runtime/'display-status.json'
  with open('/var/run/fw4.lock','a') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX)
   try:
    cache.unlink(missing_ok=True)
    baseline=display({'overview':True})
    check(allowing(baseline) and baseline.get('sampled_at'),
          'UI status records a timestamped sample of a live kernel permit')
    run('nft','flush','set','inet','proxy_guard','heartbeat_ifaces')
    current=display({'overview':True})
    full=display({'live':True})
    legacy=display({'live':False})
    retain('status-samples.jsonl',{'before':baseline,'current':current,'full':full,'legacy':legacy})
    for observed in (current,full,legacy):
     check(observed['enforcement']=='blocked' and observed['permit']['remaining_seconds']==0,
           'UI status reports the removed kernel permit immediately')
    check(not cache.exists(),'neither status request writes a cached UI sample')
    streams(False,'actual forwarding closes on both address families when the live status reports the removed permit')
   finally:fcntl.flock(lock,fcntl.LOCK_UN)
  until(allowing,'periodic detection restores the kernel permit after the status check',60)
  streams(True,'IPv4/IPv6 TCP and UDP both directions recover after the native permit is restored')
 elif case=='critical_state':
  apply({'check_mode':'web','interval':'5','timeout':'4'})
  first=until(allowing,'regular critical-state publication has live kernel rules')
  streams(True,'healthy data passes before simulated state publication failure')
  path=runtime/'status.json.new'
  wait(lambda:not path.exists(),10)
  path.mkdir()
  try:
   failed=until(lambda a:a.get('enforcement')=='blocked'
                and (a.get('permit',{}).get('commit') or {}).get('result')=='revoked',
                'a genuine critical-state write error revokes the live kernel permit',45)
   check(failed['permit']['remaining_seconds']==0,'critical write failure leaves no eligible health permit')
   streams(False,'both address families and both transports are closed after the critical error')
  finally:
   path.rmdir()
  until(lambda a:allowing(a) and a.get('last_probe_at',0)>first.get('last_probe_at',0),
        'fresh real probe recovers after critical-state publication works again',55)
  streams(True,'critical-state recovery restores actual data')
 elif case in ('lock','lock_expired'):
  apply({'public_hb_interval':'18','public_hb_timeout':'9','public_hb_recover':'1'})
  until(allowing,'healthy traffic before lock fault',55)
  mode['public']='malformed'
  until(lambda a:a.get('enforcement')=='blocked','failed official response expires or revokes prior gate',65)
  REQUEST_WAITING.clear();RELEASE_RESPONSE.clear()
  mode['public']='hold_success'
  check(REQUEST_WAITING.wait(40),'a real HTTPS response is waiting for the fixture release')
  with open('/var/run/fw4.lock','a') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX)
   try:
    mode['public']='good'
    RELEASE_RESPONSE.set()
    stalled=wait(lambda: (row if (row.get('lease_write') or {}).get('result')=='busy' else False)
                  if (row:=runtime_json('heartbeat.json')) else False,8)
    retain('held-firewall-write.jsonl',stalled)
    check(stalled['last_ok'] and stalled['pending']=='grant',
          'successful HTTPS records a pending firewall grant while the real fw4 lock is held')
    time.sleep(.8)
    if case=='lock_expired':
     mode['public']='malformed'
     wait(lambda:time.monotonic()>stalled['success_deadline']+.4,65)
     streams(False,'held grant never permits traffic while its original proof expires')
   finally:fcntl.flock(lock,fcntl.LOCK_UN)
  sample_id=stalled['checked_uptime']
  deadline=stalled['success_deadline']
  if case=='lock_expired':
   after=until(lambda a:a.get('enforcement')=='blocked' and not a.get('heartbeat',{}).get('allowed'),
               'an expired successful observation cannot reopen the rule after lock release',20)
   check(after['permit']['remaining_seconds']==0,'an expired grant has no installed period')
   streams(False,'expired proof cannot pass real traffic after release')
   mode['public']='good'
   until(lambda a:allowing(a) and a.get('heartbeat',{}).get('last_success_uptime',0)>deadline,
         'a newly obtained HTTPS response can recover after the expired grant',65)
   streams(True,'only new evidence restores real traffic after expired grant')
  else:
   after=until(allowing,'rules apply promptly after release without another network probe',20)
   committed=runtime_json('heartbeat.json')
   retain('committed-firewall-write.jsonl',committed)
   check(committed['checked_uptime']==sample_id and committed['success_deadline']==deadline and
         committed['lease_write']['result']=='applied' and committed['lease_write']['gate_expires_uptime']<=deadline,
         'retry applies the original observation without extending its deadline')
   # ubus may round the last binary digit when encoding the same timestamp as JSON.
   check(abs(after['heartbeat']['checked_uptime']-sample_id)<=math.ulp(sample_id) and
         abs(after['heartbeat']['expires_uptime']-deadline)<=math.ulp(deadline),
         'reported observation and expiry agree with the original grant')
   check(after['heartbeat']['lease_write']['lock_wait_ms']>=600 and after['heartbeat']['lease_write']['attempt_ms']>0,
         'diagnostics separately report elapsed lock contention and the commit attempt')
   streams(True,'traffic verifies the independent permit commit')
 elif case=='lock_revoke':
  apply({'exit_check':'1','expected_exit4':'203.0.113.7','public_hb_interval':'9',
         'public_hb_timeout':'12','public_hb_fail':'3','public_hb_recover':'1'})
  first=until(allowing,'healthy official IPv4 traffic before locking revocation')
  streams(True,'both families and transports pass before the confirmed exit fault')
  REQUEST_WAITING.clear();RELEASE_RESPONSE.clear()
  mode['public']='hold_wrong_ip'
  check(REQUEST_WAITING.wait(40),'real IPv4 mismatch is waiting at the fault fixture')
  with open('/var/run/fw4.lock','a') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX)
   try:
    RELEASE_RESPONSE.set()
    def busy_revoke():
     row=runtime_json('heartbeat.json')
     return row if row.get('pending')=='revoke' and (row.get('lease_write') or {}).get('result')=='busy' else False
    held=wait(busy_revoke,12);retain('held-revocation.jsonl',held)
    check(held['exit_check']['outcome']=='mismatch' and held['last_success_uptime']>=first['heartbeat']['last_success_uptime'],
          'confirmed IPv4 failure queues revocation while the lock is held')
    mode['public']='wrong_ip'
    interim=sample('busy revocation')
    check(not interim['heartbeat']['allowed'],'diagnostics report the failed probe independently of rule commit')
   finally:fcntl.flock(lock,fcntl.LOCK_UN)
  closed=until(lambda a:a.get('enforcement')=='blocked' and 'exit_mismatch' in a.get('block_reasons',[]),
               'lock release prioritizes the confirmed failure and removes the old grant',20)
  check(closed['permit']['remaining_seconds']==0,'no old proof is extended after the busy revocation')
  streams(False,'real traffic stops after the queued revocation applies')
  mode['public']='good'
  until(allowing,'new matching evidence is required to restore after revocation',55)
  streams(True,'actual data recovers after new matching evidence')
 elif case=='web_exit_timeout':
  apply({'check_mode':'web','interval':'5','timeout':'2','recover_threshold':'1','fail_threshold':'1',
         'exit_check':'1','exit_provider':'text','expected_exit4':'203.0.113.7',
         'exit_url':'https://web-one.test/ip','exit_fallback_url':'https://web-one.test/backup'})
  until(lambda s:allowing(s) and (s.get('exit_check') or {}).get('outcome')=='match',
        'web and separate exit endpoints provide fresh healthy evidence')
  streams(True,'real forwarding before the incomplete exit query')
  mode['primary_ip']=mode['backup_ip']='timeout'
  def incomplete():
   s=runtime_json('status.json')
   e=s.get('exit_check') or {}
   return s if s.get('last_connectivity_ok') and len(s.get('probes') or [])==2 and all(
      p.get('curl_code')==0 and p.get('http_code')==204 for p in s['probes']) and e.get('outcome')=='timeout' else None
  observed=wait(incomplete,45)
  check(observed.get('last_probe_inconclusive') is True and not observed.get('last_probe_ok') and
        (observed.get('lease_write') or {}).get('probe')!=observed['last_probe_id'],
        'two healthy websites and an incomplete separate IP query do not create a new permit or a confirmed fault')
  mode['primary_ip']=mode['backup_ip']='good'
  mode['web-one']=mode['web-two']='deny'
  until(lambda s:s.get('enforcement')=='blocked' and s.get('last_connectivity_ok') is False,
        'actual failed web targets enter protection')
  failed=runtime_json('status.json')
  check(not failed.get('last_probe_inconclusive'),'a definitive web failure remains a fault')
  streams(False,'real forwarding blocks for the failed web targets')
  mode['web-one']=mode['web-two']='good'
  until(allowing,'new matching web and IP replies restore the permit')
  streams(True,'all real forwarding paths return')
 elif case=='reload':
  streams(True,'traffic passes before rule reload')
  before=sample('before missing table');old=policy()['epoch']
  mode['public']='malformed'
  run('nft','delete','table','inet','proxy_guard')
  closed=until(lambda a:a.get('enforcement')=='blocked' and policy()['epoch']!=old,
               'missing owned rules recover as a fresh closed kernel generation')
  streams(False,'traffic cannot use previous lease on replacement rules')
  mode['public']='good'
  until(lambda a:allowing(a) and a['heartbeat']['checked_uptime']>before['heartbeat']['checked_uptime'],
        'fresh probe unlocks the replacement rules')
  streams(True,'actual forwarding resumes after recovery')
 elif case=='superseded':
  apply({'public_hb_timeout':'5','public_hb_recover':'1','public_hb_interval':'6'})
  mode['public']='stall_good'
  until(lambda a:a.get('heartbeat',{}).get('probing')==True,'a valid old-configuration request is in flight')
  prior=policy()['epoch']
  uci({'exit_check':'1','expected_exit4':'203.0.113.8'})
  mode['public']='good'
  confirm_change()
  wrong=until(lambda a:a.get('enforcement')=='blocked' and policy()['epoch']!=prior and
              a.get('exit_check',{}).get('outcome')=='mismatch',
              'old response cannot authorize fresh egress policy')
  streams(False,'changed policy with a mismatched IPv4 is closed to actual data')
  mode['public']='wrong_ip'
  until(allowing,'only matching new-configuration response permits forwarding')
  streams(True,'new policy confirmed with data')
 elif case=='api_scope':
  notice=os.getenv('PG_TEST_API_SCOPE_NOTICE')=='1'
  apply({'api_enabled':'1','api_max_seconds':'130' if notice else '90','public_hb_fail':'3','public_hb_interval':'4'})
  reader=wait(uuid_value,25)
  until(allowing,'traffic passes before an API hold')
  request='scope-timed-test-0001'
  answer=call(reader,'request_block',{'seconds':120 if notice else 65,'request_id':request})
  check(answer.get('ok') and answer.get('effective'),'native API grants an exact timed interruption')
  original=runtime_json('api-requests.json')['items'][0]['until_uptime']
  streams(False,'API gate blocks both directions and both address families')
  if notice:
   apply({'public_hb_interval':'7'})
   unchanged=sample('monitoring interval changed')
   check(not unchanged['api']['scope_changed'] and
         original==runtime_json('api-requests.json')['items'][0]['until_uptime'],
         'detection interval leaves the original API scope and expiry intact')
  apply({'sources4':'198.19.231.0/29'})
  after=until(lambda a:a.get('api',{}).get('count')==1 and 'api' in a.get('block_reasons',[]),
              'the same timed request remains effective after changing the actual protection scope',32)
  current=runtime_json('api-requests.json')['items'][0]['until_uptime']
  check(original==current and current>time.monotonic(),'scope change preserves the original monotonic deadline')
  if notice:
   confirmations=[json.loads(line) for line in (Path('/mnt/pg-evidence')/'setup-scope-warning.jsonl').read_text().splitlines()]
   check(after['api']['scope_changed'] and any(row.get('api_scope_changed') for row in confirmations),
         'live status and the real confirmation explicitly indicate the scope change')
   logged=[json.loads(line) for line in (runtime/'api-events.jsonl').read_text().splitlines()]
   check(sum('更新后的保护范围' in row.get('message','') for row in logged)==1,
         'the scope change is recorded once in the independent event log')
  streams(False,'new scope remains blocked with the original API request active')
  mode['public']='malformed'
  until(lambda a: not a.get('heartbeat',{}).get('allowed') and a.get('enforcement')=='blocked',
        'independent official failure becomes active on top of the API request',42)
  cancel=call(reader,'cancel_block',{'request_id':request})
  check(cancel.get('ok') and cancel.get('cancelled'),'the owner can withdraw that request')
  streams(False,'API cancellation preserves the still-active official failure gate')
  mode['public']='good'
  until(allowing,'fresh official evidence clears the remaining reason after API cancellation')
  streams(True,'traffic restoration needs both gates clear')
 elif case=='combined_blocks':
  apply({'api_enabled':'1','api_max_seconds':'180','exit_check':'1','expected_exit4':'203.0.113.7',
         'public_hb_fail':'3','public_hb_recover':'1','public_hb_timeout':'4'})
  until(allowing,'healthy traffic before joining independent gates')
  reader=wait(uuid_value,25)
  anchor=((int(time.time())+125)//60)*60
  finish=anchor+90
  hhmm=lambda epoch:time.strftime('%H:%M:%S',time.gmtime(epoch))
  apply({'schedule_enabled':'1','schedule_start':hhmm(anchor),'schedule_end':hhmm(finish),
         'schedule_repeat':'daily','schedule_utc_offset':'+00:00'})
  until(allowing,'scheduled policy verified while the window is still ahead')
  request='three-reasons-0001'
  reply=call(reader,'request_block',{'seconds':145,'request_id':request})
  check(reply.get('ok') and reply.get('effective'),'timed API gate accepted while proxy is healthy')
  original=runtime_json('api-requests.json')['items'][0]['until_uptime']
  clock(anchor+8)
  mode['public']='wrong_ip'
  all_active=until(lambda a:{'schedule','api','exit_mismatch'}<=set(a.get('block_reasons',[]))
                   and a.get('exit_check',{}).get('outcome')=='mismatch',
                   'scheduled, timed API and confirmed exit fault coexist in native rules',48)
  check(all_active['enforcement']=='blocked' and
        runtime_json('api-requests.json')['items'][0]['until_uptime']==original,
        'the wall-clock change does not change the independent API deadline')
  streams(False,'three simultaneous reasons stop actual forwarding')
  reply=call(reader,'cancel_block',{'request_id':request})
  check(reply.get('ok') and reply.get('cancelled'),'the caller can remove its API request')
  until(lambda a:'api' not in a.get('block_reasons',[]) and
        {'schedule','exit_mismatch'}<=set(a.get('block_reasons',[])),
        'canceling API hold preserves the scheduled and confirmed exit reasons')
  streams(False,'the other two reasons still block actual forwarding')
  clock(finish+5)
  until(lambda a:not a.get('schedule',{}).get('active') and a.get('enforcement')=='blocked'
        and 'exit_mismatch' in a.get('block_reasons',[]),
        'the window may end while a wrong exit still keeps the rule closed',48)
  streams(False,'the wrong exit alone blocks both families and transports')
  mode['public']='good'
  until(allowing,'new matching evidence lifts the final remaining gate',55)
  streams(True,'real forwarding resumes when the active reasons have cleared')
 elif case in ('offload_software','offload_hardware','offload_live','bridge_filter'):
  first=until(allowing,'protected policy is healthy in a compatible isolated environment')
  streams(True,'compatible baseline really forwards both protocols and families')
  if case in ('offload_software','offload_hardware'):
   option='flow_offloading_hw' if case=='offload_hardware' else 'flow_offloading'
   item='firewall.@defaults[0].'+option
   value=run('uci','-q','get',item,check=False).strip()
   run('uci','set',item+'=1');run('uci','commit','firewall')
   def restore():
    if value:run('uci','set',item+'='+value)
    else:run('uci','-q','delete',item,check=False)
    run('uci','commit','firewall')
   expected='configured_offload'
  elif case=='offload_live':
   if os.getenv('PG_TEST_GROUPED_NFT_READ')=='1':
    grouped_code=("package.path='/usr/lib/?.lua;'..package.path; "
                  "local w=require('proxy-guard.worker');local j=require('luci.jsonc'); "
                  "print(j.stringify(w.table_state(nil,true)))")
    baseline_group=json.loads(run('lua','-e',grouped_code))
    retain('grouped-nft-worker-baseline.jsonl',baseline_group)
    check(baseline_group.get('complete') and baseline_group.get('global')=={'update':False,'offload':False},
          'the installed worker reads the normal rules and empty global flowtable view in one batch')
   definition='table inet pg_isolated_offload {\n flowtable f { hook ingress priority 0; devices = { "hb-in" }; }\n}\n'
   result=subprocess.run(['nft','-f','-'],input=definition,text=True,capture_output=True,timeout=12)
   assert result.returncode==0,result.stderr
   def restore():
    run('nft','delete','table','inet','pg_isolated_offload')
   expected='running_offload'
  else:
   path=Path('/proc/sys/net/bridge/bridge-nf-call-iptables')
   if not path.is_file():run('modprobe','br_netfilter')
   previous=path.read_text()
   path.write_text('1\n')
   def restore():
    path.write_text(previous)
   expected='bridge_filtering'
  try:
   if case=='offload_live' and os.getenv('PG_TEST_GROUPED_NFT_READ')=='1':
    query='list table inet proxy_guard; list tables; list flowtables'
    raw_grouped=run('nft','-j',query)
    Path('/mnt/pg-evidence/grouped-nft-read.raw.jsonl').write_text(raw_grouped)
    owned,tables,flowtables=[json.loads(line)['nftables'] for line in raw_grouped.splitlines() if line.strip()]
    check(any(row.get('rule',{}).get('table')=='proxy_guard' for row in owned),
          'compound native read preserves the complete owned policy')
    check(any(row.get('table',{}).get('name')=='fw4' for row in tables),
          'compound native read includes other table names without their rules')
    check(any(row.get('flowtable',{}).get('table')=='pg_isolated_offload' for row in flowtables),
          'compound native read includes the actual active flowtable')
    runtime=json.loads(run('lua','-e',grouped_code))
    retain('grouped-nft-worker.jsonl',runtime)
    check(runtime.get('exists') and (runtime.get('global') or {}).get('offload') is True,
          'the installed worker consumes the native grouped output without an individual-read fallback')
   raw=json.loads(run('ubus','-S','call','uci','get','{"config":"proxy_guard","section":"main"}'))['values']
   response=json.loads(run('ubus','-S','call','proxy_guard','preflight',
                           json.dumps({'draft':json.dumps(raw)}),check=False))
   retain('compatibility-preflight.jsonl',response)
   check(response.get('read_only') and not response.get('ok') and
         any(row['code']==expected and row['level']=='error' for row in response.get('checks',[])),
         'live read-only preflight identifies the actual incompatible condition')
   until(lambda s:s.get('enforcement')=='unverified' and bool(s.get('firewall_error')),
         'the worker cannot report verified protection during the incompatible condition',28)
   until(lambda s:s.get('permit',{}).get('remaining_seconds')==0,
         'the worker does not renew the ordinary allow permit in this incompatible condition',38)
   preview=dict(raw,mode='monitor')
   monitor=json.loads(run('ubus','-S','call','proxy_guard','preflight',
                          json.dumps({'draft':json.dumps(preview)}),check=False))
   retain('compatibility-preflight.jsonl',monitor)
   check(monitor.get('ok') and not {'interfaces','configured_offload','running_offload','kernel_features'}&
         {row['code'] for row in monitor.get('checks',[])},'monitor preview omits the guard-only hard checks')
   apply({'mode':'monitor'})
   until(lambda s:s.get('mode')=='monitor' and not s.get('firewall_present'),
         'actual monitor mode applies without protection in the incompatible environment',35)
   streams(True,'monitor-only mode retains ordinary dual-stack access')
  finally:
   restore()
  apply({'mode':'guard'})
  until(lambda s:allowing(s) and s.get('heartbeat',{}).get('last_success_uptime',0)>first['heartbeat']['last_success_uptime'],
        'restoring compatibility requires new official HTTPS evidence',60)
  streams(True,'normal forwarding resumes after both runtime and the proxy are verified')
 elif case=='clock_recovery_order':
  from native_clock_recovery_order import exercise
  exercise(apply,until,streams,run,wait,check,clock,runtime)
 elif case=='clock_shared_grant':
  apply({'check_mode':'web','interval':'5','timeout':'2',
         'passwall_watch':'0','schedule_enabled':'1','schedule_repeat':'daily',
         'schedule_start':time.strftime('%H:%M:%S',time.gmtime(time.time()+1800)),
         'schedule_end':time.strftime('%H:%M:%S',time.gmtime(time.time()+2100))})
  until(allowing,'verified schedule permit before the simultaneous clock change')
  streams(True,'private IPv4/IPv6 TCP/UDP before the clock change')
  upfile=runtime/'clock-epoch'
  def epoch():
   return upfile.read_text() if upfile.is_file() else ''
  def lease():
   rows=json.loads(run('nft','-j','list','set','inet','proxy_guard','healthy_ifaces'))['nftables']
   return next((item['set'].get('elem',[]) for item in rows if 'set' in item),[])
  with open('/var/lock/proxy-guard.lock','a') as worker,open('/var/run/fw4.lock','a') as fw:
   fcntl.flock(worker,fcntl.LOCK_EX)
   fcntl.flock(fw,fcntl.LOCK_SH)
   old_epoch=epoch()
   clock(time.time()+60)
   wait(lambda:epoch() and epoch()!=old_epoch,15)
   time.sleep(1.8)
   before=lease()
   # Simulate the final netlink step of a grant writer that acquired the
   # shared fw4 lock and validated the old epoch before the time change.
   script='flush set inet proxy_guard healthy_ifaces\nadd element inet proxy_guard healthy_ifaces { "hb-in" timeout 16s }\n'
   command=subprocess.run(['nft','-f','-'],input=script,text=True,capture_output=True,timeout=8)
   assert command.returncode==0,command.stderr
   stale=lease()
   retain('clock-inflight-permit.jsonl',{'before_final_write':before,'last_old_write':stale,'epoch':epoch()})
   fcntl.flock(fw,fcntl.LOCK_UN)
   try:
    wait(lambda:not lease(),7)
   finally:
    retain('clock-inflight-permit.jsonl',{'after_barrier':lease(),'epoch':epoch()})
   check(not lease(),'clock observer revokes after the pre-change shared writer exits, with main worker still held')
   streams(False,'both transport protocols and IP families stop until a new probe')
  until(allowing,'fresh verification restores forwarding after the clock change',55)
  streams(True,'real traffic resumes after the clock generation changes')
 elif case in ('schedule','clock','cross_midnight'):
  # A real selected weekday window under a non-hour UTC offset. The fixture CA
  # remains valid because the time steps stay close to the guest's boot date.
  apply({'check_mode':'web','interval':'5','timeout':'2','web_sensitive_interval':'1','passwall_watch':'0'})
  until(allowing,'third-party HTTPS ready before schedule')
  base=int(time.time())
  start=((base+95)//60)*60
  end=start+60
  offset=330*60
  midnight=None
  if case=='cross_midnight':
   midnight=((base+offset)//86400+1)*86400-offset
   if midnight-base<120:midnight+=86400
   clock(midnight-95)
   start=midnight-8;end=midnight+42
  hhmm=lambda epoch:time.strftime('%H:%M:%S',time.gmtime(epoch+offset))
  weekday=str(int(time.strftime('%u',time.gmtime(start+offset))))
  apply({'schedule_enabled':'1','schedule_start':hhmm(start),'schedule_end':hhmm(end),
         'schedule_weekdays':weekday,'schedule_repeat':'weekdays','schedule_utc_offset':'+05:30'})
  if case=='clock':
   initial_clock=(runtime/'clock-epoch').read_text() if (runtime/'clock-epoch').is_file() else None
   initial_watch=(runtime/'fast_watch.pid').read_text()
   clock(start+12)
   until(lambda a:a.get('schedule',{}).get('active') and a.get('enforcement')=='blocked',
         'forward wall-clock step crosses into active blocked interval')
   streams(False,'real traffic blocked inside the stepped interval')
   forward_epoch=wait(lambda: epoch if (epoch:=(runtime/'clock-epoch').read_text()
                       if (runtime/'clock-epoch').is_file() else None) and epoch!=initial_clock else False,16)
   check((runtime/'fast_watch.pid').read_text()==initial_watch,
         'independent clock observer detects the wall step without crashing or restarting')
   before_backward=time.monotonic()
   clock(start-95)
   backward_epoch=wait(lambda: epoch if (epoch:=(runtime/'clock-epoch').read_text())!=forward_epoch else False,16)
   recovered=until(lambda a:not a.get('schedule',{}).get('active') and a.get('enforcement')=='allowing'
                   and a.get('clock_epoch')==backward_epoch and a.get('last_success',0)>=int(before_backward),
         'backward step invalidates the stale schedule proof then recovers from a fresh probe',65)
   check(recovered['schedule']['next_start']-recovered['sampled_at']>=10 and
         (runtime/'fast_watch.pid').read_text()==initial_watch,
         'the independent observer stayed running and recovery occurred before the next boundary')
   streams(True,'real traffic restored after fresh check outside window')
  else:
   until(allowing,'traffic allowed before configured schedule boundary')
   streams(True,'both traffic directions work before the window')
   until(lambda a:a.get('schedule',{}).get('active') and a.get('enforcement')=='blocked',
         'selected weekday window starts in the kernel with UTC offset',140)
   streams(False,'both traffic directions close in the window')
   if midnight is not None:
    until(lambda a:time.time()>midnight and a.get('schedule',{}).get('active') and a.get('enforcement')=='blocked',
          'a selected-day window remains blocked on the following local date',35)
    streams(False,'cross-midnight window still blocks actual TCP and UDP')
   until(lambda a:a.get('probe_waiting')=='schedule','outside preflight band the reason identifies the scheduled suspension',20)
   early=until(lambda a:a.get('schedule',{}).get('active') and a.get('last_probe_ok')==True and a.get('last_probe_at',0)>end-23,
         'third-party checks really advance again before the window ends',75)
   retain('schedule-before-live.jsonl',times())
   released=until(allowing,'fresh evidence releases at the scheduled boundary',32)
   retain('schedule-after-live.jsonl',times())
   check(released['sampled_at']-end<5 and released['last_success_at']>=early['last_success_at'],
         'prearmed Window release uses recent data and adds no 15-second recovery wait')
   streams(True,'IPv4/IPv6 TCP/UDP resumes directly after the boundary')
 else:raise ValueError(case)
def start_probe_fixture(request_timeout=4, ready_by=45):
 cert_key=os.environ.get('PG_TEST_CERT_KEY','rsa')
 assert cert_key in ('rsa','ecdsa')
 key_options=['-newkey','rsa:2048'] if cert_key=='rsa' else ['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1']
 subprocess.run(['openssl','req','-x509',*key_options,'-nodes','-keyout',str(ROOT/'key.pem'),
     '-out',str(ROOT/'cert.pem'),'-days','3','-subj','/CN=heartbeat.test','-addext',
     'subjectAltName=DNS:heartbeat.test,DNS:web-one.test,DNS:web-two.test,DNS:hb.pghb.app'],
     stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True,timeout=80)
 (Path('/mnt/pg-evidence')/'fixture-certificate.txt').write_text(run('openssl','x509','-noout','-subject','-fingerprint','-sha256','-in',str(ROOT/'cert.pem'))+'key: '+cert_key+'\n')
 with open('/etc/ssl/certs/ca-certificates.crt','ab')as f:f.write((ROOT/'cert.pem').read_bytes())
 http=TLSServer(('127.0.0.1',19443),HTTP);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(ROOT/'cert.pem',ROOT/'key.pem')
 http.socket=ctx.wrap_socket(http.socket,server_side=True)
 socks=SOCKS(('127.0.0.1',19080),Socks)
 for srv in [http,socks]:threading.Thread(target=srv.serve_forever,daemon=True).start()
 # A vendor image can still be starting services while the isolated TLS process
 # gets its first timeslice. Record fixture readiness separately from the guard.
 def fixture_ready():
  p=subprocess.run(['curl','-q','--silent','--show-error','--proxy','socks5h://127.0.0.1:19080',
                    '--noproxy','','--max-time',str(request_timeout),'https://hb.pghb.app/'],
                   capture_output=True,timeout=16)
  with (Path('/mnt/pg-evidence')/'fixture-readiness.jsonl').open('a') as log:
   log.write(json.dumps({'uptime':time.monotonic(),'curl':p.returncode,
                        'stderr':p.stderr.decode(errors='replace'),'matches':p.stdout==PUBLIC_BODY})+'\n')
  return p.returncode==0 and p.stdout==PUBLIC_BODY
 wait(fixture_ready,ready_by)

def main():
 # Assert the native source fixture has registered the expected methods.
 check(Path('/www/cgi-bin/proxy-guard-api').is_file() and not Path('/usr/libexec/rpcd/proxy_guard_api').exists(),
       'package exposes the HTTPS API and has no separate rpcd API object')
 cfg=run('uci','export','proxy_guard');(ROOT/'original.uci').write_text(cfg)
 uci({'enabled':'0'})
 run('/etc/init.d/proxy-guard','stop')
 assert not any(i.get('table',{}).get('name')=='proxy_guard' for i in json.loads(run('nft','-j','list','tables'))['nftables']), 'disabled fixture still has an active guard table'
 # Disposable fixture baseline, local veth paths only.
 if Path('/etc/init.d/nikki').exists():run('/etc/init.d/nikki','stop')
 run('nft','flush','table','inet','fw4')
 run('python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),'setup')
 traffic_cases=[(fam,proto,ns,dest) for fam in ('4','6') for proto in ('tcp','udp')
                for ns,dest in (('hblan','232'),('hbwan','231'))]
 def private_flow(fam,proto,ns,dest):
  return subprocess.run(['ip','netns','exec',ns,'python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),'probe',fam,proto,dest]).returncode==0
 for case in traffic_cases:
  wait(lambda:private_flow(*case),7)
 check(True,'unprotected lab baseline carries IPv4/IPv6 TCP and UDP in both directions')
 if os.getenv('PG_TEST_STABILITY'):
  for ns in ('hblan','hbwan'):
   proc=subprocess.Popen(['ip','netns','exec',ns,'python3','-B','-u',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),'batch'],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   FLOW_PROCESSES[ns]=proc
   ready,_,_=select.select([proc.stdout],[],[],15)
   assert ready and proc.stdout.readline().strip()=='READY',ns
 start_probe_fixture()
 check(True,'real TLS/SOCKS fixture reachable before enabling protection')
 if os.getenv('PG_TEST_STABILITY')=='curl_probe':
  options={'base':[],'numeric_cache':['--resolve','127.0.0.1:19080:127.0.0.1'],
           'timeout_signal':['--connect-timeout','2'],'http_limit2':['--max-time','2','--connect-timeout','2']}
  results={}
  for label,extra in options.items():
   args=['curl','-q','-v','--proxy','socks5h://127.0.0.1:19080','--noproxy','','--max-time','1',
       '--connect-timeout','1',*extra,'https://hb.pghb.app/']
   completed=subprocess.run(args,capture_output=True,text=True,timeout=15)
   results[label]={'code':completed.returncode,'output':completed.stdout,'diagnostic':completed.stderr}
  results['curl_version']=run('curl','--version')
  results['timeout_tool']=run('sh','-c','command -v timeout; command -v ucode',check=False)
  Path('/mnt/pg-evidence/curl-timeout-comparison.json').write_text(json.dumps(results,indent=2))
  return finish()
 COUNTS.clear();PGHB_CALLS.clear()
 run('uci','-q','delete','proxy_guard.main',check=False)
 script="""set proxy_guard.main=proxy_guard
set proxy_guard.main.enabled='1'
set proxy_guard.main.mode='guard'
set proxy_guard.main.setup_complete='1'
set proxy_guard.main.interfaces='hb-in'
set proxy_guard.main.sources4='198.19.231.0/24'
set proxy_guard.main.sources6='2001:db8:231::/64'
set proxy_guard.main.local4='198.19.231.0/24'
set proxy_guard.main.local6='fd00::/64'
set proxy_guard.main.proxy_ports='19080'
add_list proxy_guard.main.targets='https://web-one.test/generate_204|204'
add_list proxy_guard.main.targets='https://web-two.test/generate_204|204'
set proxy_guard.main.passwall_watch='0'
set proxy_guard.main.client_auto_ports='0'
set proxy_guard.main.proxy_client='auto'
set proxy_guard.main.socks_port='19080'
set proxy_guard.main.startup_grace='0'
set proxy_guard.main.self_heal='0'
set proxy_guard.main.exit_check='0'
set proxy_guard.main.interval='5'
set proxy_guard.main.timeout='2'
set proxy_guard.main.fail_threshold='1'
set proxy_guard.main.recover_threshold='1'
set proxy_guard.main.check_mode='public'
set proxy_guard.main.public_hb_url='https://ignored.test/'
set proxy_guard.main.public_hb_interval='3'\nset proxy_guard.main.public_hb_sensitive_interval='1'
set proxy_guard.main.public_hb_timeout='3'
set proxy_guard.main.public_hb_fail='1'
set proxy_guard.main.public_hb_recover='2'
set proxy_guard.main.api_enabled='0'
set proxy_guard.main.api_default_seconds='6'
set proxy_guard.main.api_max_seconds='30'
commit proxy_guard
"""
 subprocess.run(['uci','batch'],input=script,text=True,check=True)
 confirm_change()
 wait(lambda:state().get('enforcement')=='allowing',45)
 check(COUNTS and all(path=='/' for _,path in COUNTS),'official mode only sends basic HTTPS requests; a raw URL override is ignored')
 check(state().get('heartbeat',{}).get('allowed'),'exact official response through real TLS/SOCKS confirms the permit')
 if os.getenv('PG_TEST_STABILITY'):
  stability_case(os.environ['PG_TEST_STABILITY'],private_flow,traffic_cases)
  return finish()
 if os.getenv('PG_TEST_NEW_ONLY'):
  users=accounts()
  latest_changes(users,private_flow)
  if os.getenv('PG_TEST_REPEAT_MODE'):
   mode_switches(wait(uuid_value,15),users['pgdenied'])
  return finish()
 if os.getenv('PG_TEST_EXIT_ONLY'):
  exit_provider_cases()
  return finish()
 if os.getenv('PG_TEST_MODE_ONLY'):
  users=accounts()
  apply({'api_enabled':'1'})
  mode_switches(wait(uuid_value,15),users['pgdenied'])
  return finish()
 if not os.getenv('PG_TEST_TAIL_ONLY'):
  for fam in ['4','6']:
   for proto in ['tcp','udp']:
    for ns,dest in [('hblan','232'),('hbwan','231')]:
     check(private_flow(fam,proto,ns,dest),'healthy bidirectional '+fam+' '+proto+' '+ns)
    Path('/tmp/hb-flow-'+fam+'-'+proto+'.jsonl').unlink(missing_ok=True)
    subprocess.Popen(['ip','netns','exec','hblan','python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),'flow',fam,proto],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  for bad in ([] if os.getenv('PG_TEST_RESUME_API') else ['deny','redirect','malformed','empty','timeout']):
   mode['public']=bad;wait(lambda:state().get('enforcement')=='blocked',15)
   check(state().get('heartbeat',{}).get('allowed') is False,'heartbeat rejects '+bad)
   mode['public']='good';wait(lambda:state().get('enforcement')=='allowing',20)
   check(state()['heartbeat']['successes']==2,'recovery threshold after '+bad)
  users=accounts()
  check(http_api(None)[0]==403,'API defaults off')
  check(not API_UUID.exists(),'API off has no UUID')
  apply({'api_enabled':'1'})
  wait(lambda:state().get('enforcement')=='allowing')
  one=reader=wait(uuid_value,15)
  check(API_UUID.stat().st_mode&0o777==0o600,'UUID is private to the router administrator')
  code, value=http_api(one)
  check(code==200 and value.get('ok') and value['uuid']==one,'valid UUID returns status and UUID')
  code, value=http_api(None,headers={'Cookie':'sysauth_https='+users['pgadmin']})
  check(code==401 and 'uuid' not in value,'LuCI session cookie alone cannot call the API')
  check(http_api(users['pgadmin'])[0]==401,'router session is not an API credential')
  admin=rpc(users['pgadmin'],'proxy_guard','api_credentials')
  check(admin['result'][1]['uuid']==one,'LuCI administrator can copy the applied UUID')
  check(is_error(rpc(users['pgreadonly'],'proxy_guard','api_credentials')),'read-only LuCI role cannot retrieve UUID')
  admin_log=rpc(users['pgadmin'],'proxy_guard','logs')['result'][1]
  public_log=rpc(users['pgreadonly'],'proxy_guard','logs')['result'][1]
  check(any(row.get('api_uuid')==one for row in admin_log['entries']) and one not in json.dumps(public_log),
        'only administrators see the full UUID in the event log')
  check(call(one,'request_block',{'seconds':31}).get('error')=='invalid_duration','excess duration rejected')
  check(call(one,'request_block',{'seconds':-1}).get('error')=='invalid_duration','negative duration rejected')
  check(http_api(one,'block')[0]==405,'GET cannot create a block')
  check(http_api(one,'block',{'seconds':5},headers={'Content-Type':'text/plain'})[0]==415,'mutation requires a JSON body')
  lock=subprocess.Popen(['ucode','-e',"import {open} from 'fs';let h=open('/var/lock/proxy-guard-api.lock','a');h.lock('x');sleep(5000);"])
  time.sleep(.5)
  rejected=http_api(one,'block',{'seconds':5,'request_id':'blocked-by-lock'})
  check(rejected[0]==503 and rejected[1].get('error')=='busy','busy API lock returns an explicit rejection')
  check(state()['enforcement']=='allowing','ordinary API lock contention does not create a proxy fault')
  lock.wait(timeout=10)
  a=call(one,'request_block',{'seconds':30,'request_id':'owned-request-one'})
  check(a['ok'] and a['effective'] and state()['enforcement']=='blocked','API blocks immediately with an effective kernel verdict')
  for fam in ['4','6']:
   for proto in ['tcp','udp']:
    p=subprocess.run(['ip','netns','exec','hblan','python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),'probe',fam,proto])
    check(p.returncode!=0,'API blocks actual '+fam+' '+proto+' traffic')
    rows=[json.loads(x)for x in Path('/tmp/hb-flow-'+fam+'-'+proto+'.jsonl').read_text().splitlines()]
    check(any(not x['ok'] for x in rows[-4:]),'API blocks established '+fam+' '+proto+' flow')
  b=call(one,'request_block',{'seconds':30,'request_id':'owned-request-one'})
  check(b['ok'] and call(one,'status')['api']['count']==1,'idempotent retry does not duplicate or extend')
  check(call(one,'request_block',{'seconds':29,'request_id':'owned-request-one'}).get('error')=='request_conflict',
        'conflicting retry rejected')
  check(http_api(None,'cancel',{'request_id':'owned-request-one'})[0]==401 and state()['enforcement']=='blocked',
        'unauthenticated cancellation cannot remove a block')
  b=call(one,'request_block',{'seconds':20})
  call(one,'cancel_block',{'request_id':'owned-request-one'})
  check(state()['enforcement']=='blocked','overlapping request keeps block active')
  call(one,'cancel_block',{'request_id':b['request_id']})
  wait(lambda:state()['enforcement']=='allowing')
  check(True,'last withdrawal restores only when ordinary gates allow')
  call(one,'request_block',{'seconds':2});wait(lambda:state()['enforcement']=='allowing',10)
  check(True,'bounded request expires automatically')
  mode['public']='deny';wait(lambda:state()['enforcement']=='blocked',15)
  a=call(one,'request_block',{'seconds':8})
  call(one,'cancel_block',{'request_id':a['request_id']})
  check(state()['enforcement']=='blocked','API cancellation never overrides an official HTTPS fault')
  apply({'api_enabled':'0'})
  check(http_api(one)[0]==403 and not API_UUID.exists(),'UI API disable revokes the UUID immediately')
  apply({'api_enabled':'1'})
  reader=wait(uuid_value,15)
  check(reader!=one and http_api(one)[0]==401 and http_api(reader)[0]==200,
        're-enabling rotates the UUID and rejects the previous UUID')
  check(state()['enforcement']=='blocked','API disable preserves other blocking gates')
  mode['public']='good';wait(lambda:state()['enforcement']=='allowing')
 if not os.getenv('PG_TEST_TAIL_ONLY'):
  mode_switches(reader,users['pgdenied'])
 if os.getenv('PG_TEST_UUID_ONLY'):return finish()
 if Path('/etc/nikki/run/config.yaml').is_file():
  fast_heartbeat_boundary()
 elif not os.getenv('PG_TEST_TAIL_ONLY'):
  raise AssertionError('Nikki fixture required for the fast service boundary case')
 # Dead detector cannot retain an infinite authorization.
 pid=Path('/var/run/proxy-guard/heartbeat_watch.pid').read_text().strip()
 run('kill','-STOP',pid)
 saved_heartbeat=json.loads(Path('/var/run/proxy-guard/heartbeat.json').read_text())
 deadline=saved_heartbeat['success_deadline']
 remaining=max(0,deadline-time.monotonic())
 wait(lambda:state()['enforcement']=='blocked',remaining+8)
 check(json.loads(Path('/var/run/proxy-guard/heartbeat.json').read_text())['success_deadline']==deadline,
       'heartbeat permit expires against the original deadline when its monitor stalls')
 run('kill','-CONT',pid);wait(lambda:state()['enforcement']=='allowing',25)
 run('/etc/init.d/proxy-guard','stop')
 check(state()['enforcement']=='blocked','explicit stop keeps scoped protection closed')
 time.sleep(.2)
 leftovers=[]
 for f in Path('/proc').glob('[0-9]*/cmdline'):
  try:
   args=f.read_bytes().split(b'\0')
   if len(args)>2 and args[1] in [b'/usr/lib/proxy-guard/extension-lock.uc',b'/usr/lib/proxy-guard/extension-main.lua'] and args[2] in [b'heartbeat',b'heartbeat_gate',b'api_sync']:leftovers.append(f.parent.name)
  except OSError:pass
 check(not leftovers,'stop leaves no heartbeat workers or inherited locks behind')
 finish()
def finish():
 (ROOT/'results.json').write_text(json.dumps({'ok':True,'checks':RESULT,'requests':len(COUNTS)},indent=2))
 print(json.dumps({'ok':True,'count':len(RESULT),'requests':len(COUNTS)}),flush=True)
if __name__=='__main__':
 try:main()
 except BaseException as e:
  (ROOT/'results.json').write_text(json.dumps({'ok':False,'checks':RESULT,'error':repr(e),'requests':len(COUNTS)},indent=2))
  if os.getenv('PG_TEST_STABILITY'):
   probe=['curl','-q','-v','--proxy','socks5h://127.0.0.1:19080','--noproxy','','--tlsv1.3','--tls-max','1.3']
   capture=Path('/mnt/pg-evidence/direct-fixture-probe.txt')
   capture.write_text(''.join(run(*probe,'--max-time',duration,'--connect-timeout',duration,'https://hb.pghb.app/',check=False) for duration in ('1','3')))
   Path('/mnt/pg-evidence/fixture-requests.json').write_text(json.dumps(PGHB_CALLS,indent=2))

  try:print('STATE',json.dumps(state()),flush=True)
  except Exception as detail:print('STATE_UNAVAILABLE',repr(detail),flush=True)
  print(run('logread'),flush=True)
  raise
 finally:
  for worker in FLOW_PROCESSES.values():
   worker.stdin.close()
   try:worker.wait(timeout=6)
   except subprocess.TimeoutExpired:worker.terminate()
  run('python3',str(Path(__file__).resolve().with_name('heartbeat_network_fixture.py')),'cleanup',check=False)
