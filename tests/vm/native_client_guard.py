# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from pathlib import Path
import os,sys,subprocess,json,time,traceback,socket,concurrent.futures,http.cookiejar,urllib.request,urllib.parse,tempfile,hashlib
assert os.geteuid()==0 and Path('/etc/pgvm-fixture').exists()
checks=[];began=time.monotonic()
Path('/tmp/pg-native-status-history.jsonl').write_text('')
for path in ['/tmp/pg-native-dns-history.jsonl','/tmp/pg-native-flow-history.jsonl','/tmp/pg-first-blocked-status.json','/tmp/pg-completed-failure-status.json']:
 Path(path).unlink(missing_ok=True)
def run(*args,check=True,timeout=30,input=None):
 with tempfile.TemporaryFile(mode="w+t")as out,tempfile.TemporaryFile(mode="w+t")as err:
  result=subprocess.run(args,check=False,stdout=out,stderr=err,text=True,timeout=timeout,input=input)
  out.seek(0);err.seek(0);result.stdout=out.read();result.stderr=err.read()
  if check:result.check_returncode()
  return result
def ok(value,label):
 assert value,label
 checks.append(label);print('PASS '+label,flush=True)
def status(live=False):
 args = json.dumps({'live': True}) if live else '{}'
 value = run('ubus', 'call', 'proxy_guard', 'status', args, timeout=10)
 result = json.loads(value.stdout)
 # Keep every observed state, not just the last successful sample. A transient
 # UDP/HTTPS failure can restart the stable period before a timeout assertion.
 if not live:
  with Path('/tmp/pg-native-status-history.jsonl').open('a') as history:
   history.write(json.dumps({'observed_monotonic': time.monotonic(), 'status': result}) + '\n')
 return result
def wait(pred,label,seconds):
 end=time.monotonic()+seconds;last={}
 while time.monotonic()<end:
  last=status()
  if pred(last):ok(True,label);return last
  time.sleep(.7)
 raise AssertionError(label+': '+json.dumps(last)[:1800])
draft={}
def setuci(key,value):
 assert key.startswith('proxy_guard.main.');draft[key.split('.',2)[2]]=str(value)
def listuci(key,values):
 assert key.startswith('proxy_guard.main.');draft[key.split('.',2)[2]]=list(values)
def rpc(obj,method,value):
 p=run('ubus','-t','15','call',obj,method,json.dumps(value),timeout=22)
 r=json.loads(p.stdout)if p.stdout.strip()else{}
 assert r.get('ok',True) is not False,(method,r)
 return r
def outage(enable):
 if enable:
  run('ip','netns','exec','pgwan','nft','-f','-',input='table inet pg_fixture_outage { chain input { type filter hook input priority -300; policy accept; tcp dport 443 drop;\n }\n}\n')
 else:run('ip','netns','exec','pgwan','nft','delete','table','inet','pg_fixture_outage')
child_code=r"""
import socket,json,sys,concurrent.futures,secrets,time,os
from pathlib import Path
def mark(event,name,**kw):
 with Path('/tmp/pg-native-flow-history.jsonl').open('a')as f:f.write(json.dumps(dict(event=event,name=name,pid=os.getpid(),wall=time.time(),uptime=time.monotonic(),**kw))+'\n')
spec=[('tcp4',socket.AF_INET,socket.SOCK_STREAM,'9.9.9.9'),('udp4',socket.AF_INET,socket.SOCK_DGRAM,'9.9.9.9'),('tcp6',socket.AF_INET6,socket.SOCK_STREAM,'2001:4860:99::9'),('udp6',socket.AF_INET6,socket.SOCK_DGRAM,'2001:4860:99::9')]
sockets={}
def check(row):
 name,family,kind,host=row
 try:
  if name not in sockets:
   s=socket.socket(family,kind);s.bind(('fd77:88::2' if family==socket.AF_INET6 else '10.77.0.2',0));s.settimeout(3);mark('connecting',name,local=s.getsockname(),remote=[host,23456]);s.connect((host,23456));mark('connected',name,local=s.getsockname());sockets[name]=s
  s=sockets[name];s.settimeout(.02)
  try:
   while s.recv(4096):pass
  except OSError:pass
  s.settimeout(3);token=secrets.token_hex(8).encode();mark('sending',name,token=token.decode());s.sendall(token);data=b''
  while token not in data and len(data)<4096:
   part=s.recv(4096)
   if not part:return name,False
   data+=part
  mark('received',name,ok=token in data,length=len(data));return name,token in data
 except OSError as e:mark('error',name,error=str(e),errno=e.errno);return name,False
for line in sys.stdin:
 with concurrent.futures.ThreadPoolExecutor(max_workers=4)as pool:out=dict(pool.map(check,spec))
 print(json.dumps(out),flush=True)
"""
def dns_probe(destination):
 code=r"""
import socket,struct,json,time
from pathlib import Path
host=DEST
def mark(event,**data):
 with Path('/tmp/pg-native-dns-history.jsonl').open('a')as f:f.write(json.dumps(dict(event=event,uptime=time.monotonic(),destination=host,**data))+'\n')
mark('started')
import secrets
nonce=secrets.token_hex(6).encode()
labels=[nonce,b'proxy-guard-fixture',b'example',b'com']
q=struct.pack('!HHHHHH',0x2973,0x100,1,0,0,0)+b''.join(bytes([len(label)])+label for label in labels)+bytes([0])+struct.pack('!HH',1,1)
out={}
for tcp in [False,True]:
 family=socket.AF_INET6 if ':'in host else socket.AF_INET
 s=socket.socket(family,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM);s.settimeout(5)
 if family==socket.AF_INET6:s.bind(('fd77:88::2',0))
 try:
  mark('connecting',tcp=tcp)
  s.connect((host,53));mark('connected',tcp=tcp);s.sendall(struct.pack('!H',len(q))+q if tcp else q);r=s.recv(4096);mark('received',tcp=tcp,size=len(r))
  if tcp:
   while len(r)<2:
    part=s.recv(4096)
    if not part:raise OSError('DNS EOF')
    r+=part
   need=struct.unpack('!H',r[:2])[0]
   while len(r)<need+2:
    part=s.recv(4096)
    if not part:break
    r+=part
   if len(r)<need+2:raise OSError('truncated DNS response')
   r=r[2:need+2]
  out['tcp'if tcp else'udp']=r[:2]==q[:2] and len(r)>12 and (r[3]&15)==0 and struct.unpack('!H',r[6:8])[0]>0 and socket.inet_aton('9.9.9.9')in r
 except OSError as error:
  mark('error',tcp=tcp,error=str(error));out['tcp'if tcp else'udp']=False
 finally:s.close();mark('finished',tcp=tcp)
print(json.dumps(out))
""".replace('DEST',repr(destination))
 return json.loads(run('ip','netns','exec','pglan','python3','-c',code,timeout=20).stdout)
def persistent(label,allow):
 flow.stdin.write('check\n');flow.stdin.flush();reply=json.loads(flow.stdout.readline())
 ok(all(v is allow for v in reply.values()),label+' '+json.dumps(reply))
def fresh_paths():
 with subprocess.Popen(['ip','netns','exec','pglan','python3','-u','-c',child_code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)as p:
  p.stdin.write('check\n');p.stdin.flush();reply=json.loads(p.stdout.readline())
  p.stdin.close();p.wait(timeout=8)
 return reply
def fresh(allow,label):
 reply=fresh_paths()
 ok(all(v is allow for v in reply.values()),label+' '+json.dumps(reply))

def recovery_gate_sample():
 table = json.loads(run('nft', '-j', 'list', 'table', 'inet', 'proxy_guard', timeout=8).stdout)
 names = {'healthy_ifaces', 'heartbeat_ifaces', 'service_ifaces'}
 sets = [item['set'] for item in table['nftables'] if item.get('set', {}).get('name') in names]
 return {entry['name']: entry.get('elem', []) for entry in sets}

def recovery_observation(trace, kind, trigger=None):
 row = {'observation': kind, 'trigger': trigger}
 observations = (('nft_before', recovery_gate_sample), ('wire', fresh_paths),
                 ('nft_after', recovery_gate_sample), ('live_status', lambda: status(live=True)))
 for name, observe in observations:
  started = time.monotonic()
  try:
   result = {'value': observe()}
  except (OSError, ValueError, subprocess.SubprocessError) as error:
   result = {'error': str(error)}
  row[name] = {'start': started, 'finish': time.monotonic(), **result}
 with trace.open('a') as evidence:
  evidence.write(json.dumps(row) + '\n')

def wait_for_initial_recovery():
 label = 'successful real checks restore access into sensitive monitoring'
 timeout = 65
 def recovered(view):
  return view.get('enforcement') == 'allowing' and (view.get('fast_watch') or {}).get('phase') == 'sensitive'

 if os.getenv('PG_TEST_RECOVERY_WITNESS') != '1':
  return wait(recovered, label, timeout)

 trace = Path('/mnt/pg-evidence/recovery-wire.jsonl')
 trace.write_text(json.dumps({'outage_removed_uptime': time.monotonic(), 'timeout': timeout}) + '\n')
 with concurrent.futures.ThreadPoolExecutor(max_workers=1) as observer:
  witness = None
  def saw_initial_recovery(view):
   nonlocal witness
   heartbeat = view.get('heartbeat') or {}
   fast = view.get('fast_watch') or {}
   if witness is None and (heartbeat.get('allowed') is True or fast.get('holding') is False):
    witness = observer.submit(recovery_observation, trace, 'first_recovery',
                              {'observed_uptime': time.monotonic(), 'status': view})
   return recovered(view)

  try:
   return wait(saw_initial_recovery, label, timeout)
  except AssertionError:
   observer.submit(recovery_observation, trace, 'recovery_deadline')
   raise
try:
 case,client=sys.argv[1:]
 Path('/tmp/pg-integration-result.json').unlink(missing_ok=True)
 manifest_path=Path('/tmp/pg-final-runtime-manifest.json')
 if manifest_path.is_file():
  manifest=json.loads(manifest_path.read_text())
  mismatches=[name for name,digest in manifest['files'].items()if not Path(name).is_file()or hashlib.sha256(Path(name).read_bytes()).hexdigest()!=digest]
  ok(not mismatches,'actual final installed runtime matches the candidate manifest '+str(mismatches))
 else:
  ok(Path('/tmp/pg-client-install.rc').read_text().strip()=='0','native fixed package transaction succeeded')
 profile=json.loads(run('ucode','/usr/lib/proxy-guard/inspect-client.uc',client).stdout)
 ok(profile.get('available') is True,'actual client profile resolves')
 automatic=rpc('proxy_guard','setup_discover',{'proxy_client':'auto'})['client']
 Path('/mnt/pg-evidence/automatic-proxy.json').write_text(json.dumps(automatic,indent=2))
 if len(profile.get('installed',[]))>1:
  ok(not automatic.get('available') and automatic.get('error')=='multiple_clients_select_one',
     'automatic discovery requires manual selection when several real proxy clients are installed')
 else:
  ok(automatic.get('available') and automatic.get('client')==client and
     automatic.get('socks_port')==profile.get('socks_port'),
     'real setup automatically detects the single installed proxy and its configured SOCKS listener')
 ok(all(profile['required'].get(name)is True for name in ['tcp','udp','dns']),'all three expected client capabilities are detected')
 services=json.loads(run('ucode','/usr/lib/proxy-guard/inspect-services.uc',profile.get('dns_mode')or'dnsmasq',json.dumps(profile)).stdout)
 ok(all(services.get(name)is True for name,needed in profile['required'].items()if needed),'configured client listeners and TUN ownership are running')
 if profile.get('socks_auth_file'):
  ok(Path(profile['socks_auth_file']).stat().st_mode&0o777==0o600,'private SOCKS credential permissions')
  ok(not profile.get('socks_curl_file'),'no second credential file for the old CLI transport')
 dns_start=time.monotonic();streak=0;dns_history=[]
 while time.monotonic()-dns_start<70:
  baseline={destination:dns_probe(destination)for destination in ['10.77.0.1','fd77:88::1']};dns_history.append(baseline)
  streak=streak+1 if all(all(row.values())for row in baseline.values())else 0
  if streak>=3:break
  time.sleep(1)
 if streak<3:print('DNS_BASELINE_SAMPLES '+json.dumps(dns_history[-3:]),flush=True)
 ok(streak>=3,'DNS baseline is stable on TCP/UDP and IPv4/IPv6 before enabling protection')
 print('INFO baseline DNS startup seconds='+str(round(time.monotonic()-dns_start,2))+' failed samples='+str(sum(not all(all(row.values())for row in item.values())for item in dns_history)),flush=True)
 flow=subprocess.Popen(['ip','netns','exec','pglan','python3','-u','-c',child_code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 persistent('pre-existing TCP/UDP and IPv4/IPv6 forwarding works',True)
 check_mode=os.environ.get('PG_TEST_CHECK_MODE','web')
 assert check_mode in ('web','public')
 for key,val in {'enabled':'1','mode':'guard','proxy_client':client,'client_auto_ports':'1','passwall_watch':'1','passwall_log_watch':'1',
  'check_mode':check_mode,'exit_provider':'public' if check_mode=='public' else 'text',
  'boot_guard':'1','cf_event_check':'1','exit_url':'https://api.ipify.org','exit_fallback_url':'https://4.ident.me','exit_check':'1','expected_exit4':'9.9.9.9','expected_exit6':'','interval':'10','timeout':'5','fail_threshold':'1','recover_threshold':'1',
  'startup_grace':'0','schedule_enabled':'0','udp_check':'1','udp_server':'9.9.9.9','udp_port':'53','udp_query':'one.test','udp_timeout':'2',
  'fast_wait_enabled':'1','fast_wait_seconds':'15','fast_stable_enabled':'1','fast_stable_seconds':'60'}.items():setuci('proxy_guard.main.'+key,val)
 if check_mode=='public' and (probe_timeout:=os.getenv('PG_TEST_PUBLIC_TIMEOUT')):
  assert probe_timeout in ('2','3','5')
  setuci('proxy_guard.main.public_hb_timeout',probe_timeout)
 for key,val in {'interfaces':['br-lan'],'sources4':['10.77.0.2/32'],'sources6':['fd77:88::2/128'],'local4':['10.77.0.0/24'],'local6':['fd77:88::/64'],
  'dns_ports':['53'],'targets':['https://www.gstatic.com/generate_204|204','https://connectivity-check.ubuntu.com|204']}.items():listuci('proxy_guard.main.'+key,val)
 possible_conflicts=[port for port in profile.get('dns_ports',[]) if port!=53]
 if possible_conflicts:
  bad={**draft,'proxy_ports':[str(possible_conflicts[0])]}
  raw=run('ubus','-S','call','proxy_guard','preflight',json.dumps({'draft':json.dumps(bad)}),check=False)
  report=json.loads(raw.stdout)
  ok(report.get('ok') is False and any(row['code']=='client_mode' and row['level']=='error' for row in report.get('checks',[])),
     'native preflight rejects collisions introduced by merging manual and discovered listener roles')
 outage(True)
 auth=json.loads(Path('/tmp/pg-latest-login.json').read_text())
 sid=rpc('session','login',{'username':'root','password':auth['password']})['ubus_rpc_session']
 rpc('uci','set',{'ubus_rpc_session':sid,'config':'proxy_guard','section':'main','values':draft})
 applied=rpc('proxy_guard','apply',{'ubus_rpc_session':sid,'confirm_flow':True})
 ok(applied.get('confirmation_required')is True,'actual authenticated RPC applies session draft with confirmation')
 tx=applied['transaction'];limit=time.monotonic()+100
 while time.monotonic()<limit:
  current=rpc('proxy_guard','setup_info',{'ubus_rpc_session':sid}).get('transaction',{})
  if current.get('phase')=='confirming':break
  time.sleep(.5)
 else:raise AssertionError('native rule self-check never reached confirmation')
 rpc('proxy_guard','setup_confirm',{'ubus_rpc_session':sid,'id':tx['id'],'token':tx['token']})
 ok(True,'actual runtime rules are explicitly confirmed while the proxy is unavailable')
 s=wait(lambda s:s.get('enforcement')=='blocked','real rules report blocked during boot protection/outage',40)
 ok(set(profile.get('dns_ports',[]))<=set((s.get('client')or{}).get('dns_ports',[])),'automatic binding includes the actual redirected DNS listeners')
 persistent('existing TCP/UDP IPv4/IPv6 flows are blocked',False)
 fresh(False,'new TCP/UDP IPv4/IPv6 flows are blocked')
 # LAN DNS and management must remain accessible while public HTTPS is unavailable.
 dns=dns_probe('10.77.0.1');ok(all(dns.values()),'local DNS TCP and UDP remain available '+json.dumps(dns))
 dns6=dns_probe('fd77:88::1');ok(all(dns6.values()),'local IPv6 DNS TCP and UDP remain available '+json.dumps(dns6))
 mg=run('ip','netns','exec','pglan','curl','-q','-sS','--noproxy','*','--max-time','8','-D','-','-o','/dev/null','-w','%{http_code}',
        'http://10.77.0.1/',check=False)
 http=mg.stdout[-3:]
 Path('/mnt/pg-evidence/management-http.txt').write_text(mg.stdout+mg.stderr)
 ok(mg.returncode==0 and (http in ['200','301','302','303'] or http=='403' and 'x-luci-login-required: yes' in mg.stdout.lower()),
    'actual router management listener remains reachable while blocked')
 rootcode="import socket;s=socket.create_connection(('9.9.9.9',23456),2);s.sendall(b'router');assert s.recv(6)==b'router';print('ok')"
 ok(run('python3','-c',rootcode).stdout.strip()=='ok','router own external flow remains available while clients are blocked')
 outage(False)
 s=wait_for_initial_recovery()
 fresh(True,'new TCP/UDP IPv4/IPv6 connections work after release')
 flow.stdin.write('check\n');flow.stdin.flush();old_reply=json.loads(flow.stdout.readline())
 ok(old_reply.get('udp4') and old_reply.get('udp6'),'existing UDP associations work after release')
 print('INFO existing TCP sockets after blocking: '+json.dumps({k:v for k,v in old_reply.items()if k.startswith('tcp')}),flush=True)
 before_failure_probe=s.get('last_probe_at',0)
 outage(True);trip=time.monotonic();fault_uptime=int(float(Path('/proc/uptime').read_text().split()[0]))
 s=wait(lambda s:s.get('enforcement')=='blocked','a real failure during the 60-second sensitive period blocks access',max(18,(s.get('probe_budget')or 0)+8))
 Path('/tmp/pg-first-blocked-status.json').write_text(json.dumps(s,indent=2))
 # The kernel/watchdog can revoke a permit before the probing worker publishes.
 # Primary failure also includes exit-IP/UDP errors: an in-flight round may
 # have passed both HTTPS targets before the fault. Wait for an actual HTTPS
 # failure in a round that starts after the injected outage.
 if check_mode=='web':
  s=wait(lambda s:s.get('last_probe_at',0)>before_failure_probe and s.get('probe_started',0)>=fault_uptime and any(p.get('ok') is False for p in s.get('probes',[])),
         'a new website HTTPS failure starting after the injected outage is published',max(90,(s.get('probe_budget')or 0)*2+30))
  ok(s.get('exit_check',{}).get('attempted') is False and 'ok' not in s['exit_check'] and s['exit_check'].get('curl_code') is None,
     'third-party mode reports the separate exit check was skipped')
 else:
  s=wait(lambda s:s.get('heartbeat',{}).get('started_uptime',0)>=fault_uptime and s.get('heartbeat',{}).get('last_ok') is False,
         'live official HTTPS failure started after the injected outage',95)
  ok(s.get('exit_check',{}).get('outcome') in ['timeout','unavailable'],
     'official mode shares the failed response without classifying it as an IPv4 mismatch')
 Path('/tmp/pg-completed-failure-status.json').write_text(json.dumps(s,indent=2))
 ok((s.get('fast_watch')or{}).get('phase')in ['delay','log_wait','boot_wait','sensitive'],'sensitive failure stays in a blocking recovery phase')
 outage(False)
 s=wait(lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='sensitive','after sensitive failure recovery repeats the delay and resumes observation',50)
 fresh(True,'IPv4/IPv6 TCP/UDP work again after a sensitive-period fault')
 s=wait(lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='normal','60 seconds of stable monitoring returns to normal mode',80)
 public=json.dumps(s)+run('ubus','call','proxy_guard','logs','{}').stdout
 if profile.get('socks_auth_file'):
  auth=json.loads(Path(profile['socks_auth_file']).read_text())
  ok(auth['password']not in public and '"password":'not in public and '"username":'not in public,'status and event RPC do not expose SOCKS credentials')
 run('/etc/init.d/'+client,'stop',timeout=240)
 s=wait(lambda s:s.get('enforcement')=='blocked','native client stop revokes access',35)
 fresh(False,'native client stop blocks new TCP/UDP IPv4/IPv6 flows')
 run('/etc/init.d/'+client,'start',timeout=240)
 s=wait(lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='sensitive','native client restart restores access into sensitive monitoring',120)
 fresh(True,'native client restart restores TCP/UDP IPv4/IPv6 forwarding')
 s=wait(lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='normal','native client restart completes stable observation',100)
 if client in ('openclash','nikki'):
  auth=json.loads(Path('/tmp/pg-latest-login.json').read_text())
  sid=rpc('session','login',{'username':'root','password':auth['password']})['ubus_rpc_session']
  values={'passwall_watch':'0','passwall_log_watch':'0','boot_guard':'0','client_auto_ports':'0','socks_port':str(profile['socks_port']),
   'proxy_ports':[str(x)for x in profile['proxy_ports']],'dns_ports':list(dict.fromkeys(['53']+[str(x)for x in profile['dns_ports']]))}
  rpc('uci','set',{'ubus_rpc_session':sid,'config':'proxy_guard','section':'main','values':values})
  change=rpc('proxy_guard','apply',{'ubus_rpc_session':sid,'confirm_flow':True});tx=change['transaction'];end=time.monotonic()+110
  while time.monotonic()<end:
   if rpc('proxy_guard','setup_info',{'ubus_rpc_session':sid}).get('transaction',{}).get('phase')=='confirming':break
   time.sleep(.5)
  else:raise AssertionError('monitor-off self-check did not enter confirmation')
  rpc('proxy_guard','setup_confirm',{'ubus_rpc_session':sid,'id':tx['id'],'token':tx['token']})
  wait(lambda s:s.get('phase')=='healthy' and s.get('enforcement')=='allowing','authenticated SOCKS checks survive disabled service monitor',90)
  fresh(True,'authenticated SOCKS and IPv4/IPv6 TCP/UDP remain usable with service monitoring off')
 Path('/tmp/pg-integration-result.json').write_text(json.dumps({'ok':True,'case':case,'checks':checks,'seconds':time.monotonic()-began}))
 print('PASS COMPLETE_REAL_CLIENT_INTEGRATION '+case,flush=True)
except Exception:
 Path('/tmp/pg-integration-result.json').write_text(json.dumps({'ok':False,'case':case,'checks':checks,'error':traceback.format_exc(),'seconds':time.monotonic()-began}))
 raise
finally:
 try:
  runtime_files=['status.json','fast.json','supervision.json','supervision-events.jsonl',
   'events.jsonl','fast-events.jsonl','heartbeat.json','heartbeat-progress.json','heartbeat-events.jsonl',
   'worker-health.json','setup-result.json','control-generation','health-result.json']
  runtime={name:Path('/var/run/proxy-guard/'+name).read_text()for name in runtime_files
           if Path('/var/run/proxy-guard/'+name).exists()}
  if 'profile' in globals() and profile.get('log_path'):
   log=Path(profile['log_path'])
   if log.is_file():runtime['client_log']=log.read_text(errors='replace')[-65536:]
  p=subprocess.run(['logread'],capture_output=True,text=True,timeout=20);runtime['system_log']=p.stdout[-65536:]
  p=subprocess.run(['ps','w'],capture_output=True,text=True,timeout=20);runtime['processes']=p.stdout
  Path('/tmp/pg-runtime71.json').write_text(json.dumps(runtime))
 except Exception:pass
 if 'flow'in globals():
  flow.stdin.close();flow.terminate()
