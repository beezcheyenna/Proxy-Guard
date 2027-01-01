#!/usr/bin/env python3
"""Bounded steady-state resource and persistent-write observation in an offline router VM."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from pathlib import Path
import os,sys,json,time,subprocess,hashlib,traceback,statistics,signal
assert os.geteuid()==0 and Path('/etc/pgvm-fixture').is_file() and Path('/etc/openwrt_release').is_file()
D=Path(sys.argv[1]);assert not D.exists();D.mkdir(parents=True)
duration=int(sys.argv[2])if len(sys.argv)>2 else 1200;assert 300<=duration<=1800
checks=[];samples=[];captures=[];result={'ok':False,'duration_seconds':duration,'checks':checks}
def run(args):
 p=subprocess.run(args,capture_output=True,text=True,timeout=30);assert p.returncode==0,(args[:3],p.returncode,p.stderr[-1000:]);return p.stdout
flow_code = r"""
import concurrent.futures
import json
import secrets
import socket
import time

flows = [
    ('tcp4', socket.AF_INET, socket.SOCK_STREAM, '9.9.9.9'),
    ('udp4', socket.AF_INET, socket.SOCK_DGRAM, '9.9.9.9'),
    ('tcp6', socket.AF_INET6, socket.SOCK_STREAM, '2001:4860:99::9'),
    ('udp6', socket.AF_INET6, socket.SOCK_DGRAM, '2001:4860:99::9'),
]

def exchange(entry):
    name, family, transport, host = entry
    source = 'fd77:88::2' if family == socket.AF_INET6 else '10.77.0.2'
    token = secrets.token_hex(12)
    peer = (host, 23456)
    detail = {'token':token, 'peer':peer, 'ok':False, 'started':time.monotonic()}
    with socket.socket(family, transport) as connection:
        connection.settimeout(3)
        connection.bind((source, 0))
        detail['source'] = connection.getsockname()
        try:
            connection.connect(peer)
            connection.sendall(token.encode())
            detail['sent'] = time.monotonic()
            detail['ok'] = connection.recv(4096) == token.encode()
        except OSError as error:
            detail['error'] = str(error)
    detail['finished'] = time.monotonic()
    return name, detail

with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    print(json.dumps(dict(pool.map(exchange, flows))))
"""

def wire_details():
 return json.loads(run(['ip','netns','exec','pglan','python3','-c',flow_code]))

def probe(label):
 values={name:detail['ok'] for name,detail in wire_details().items()}
 good(all(values.values()),label+' '+json.dumps(values))

def status_view(value):
 fields=('enforcement','phase','firewall_error','firewall_present','interfaces_ready','stale',
         'sampled_at','block_reasons','permit','fast_watch','heartbeat')
 return {key:value.get(key) for key in fields}
def rpc(o,m,payload=None):
 r=json.loads(run(['ubus','-t','20','call',o,m,json.dumps(payload or {})])or'{}');assert r.get('ok',True)is not False,r;return r
def good(v,label):
 assert v,label;checks.append(label);print('PASS',label,flush=True)
def identities():
 out={}
 for n in ['daemon','fast_watch','heartbeat_watch','supervisor']:
  pid=int(Path('/var/run/proxy-guard/'+n+'.pid').read_text())
  stat=Path('/proc/'+str(pid)+'/stat').read_text().rsplit(') ',1)[1].split()
  assert stat[0] not in ('Z','X','T','t')
  argv=Path('/proc/'+str(pid)+'/cmdline').read_bytes()
  assert b'proxy-guard'in argv
  out[n]={'pid':pid,'started':stat[19],'fds':len(list(Path('/proc/'+str(pid)+'/fd').iterdir()))}
 return out
def persistent():
 out={}
 files=[Path('/etc/config/proxy_guard')]+sorted(Path('/etc/proxy-guard').rglob('*'))
 for p in files:
  if p.is_file():
   st=p.stat();out[str(p)]={'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'mtime_ns':st.st_mtime_ns,'size':st.st_size}
 return out
def apply(values,restore=False):
 sid=rpc('session','login',{'username':'root','password':'','timeout':3600})['ubus_rpc_session']
 if restore:
  current=rpc('uci','get',{'config':'proxy_guard','section':'main'})['values']
  for k in current:
   if not k.startswith('.')and k not in values:rpc('uci','delete',{'ubus_rpc_session':sid,'config':'proxy_guard','section':'main','option':k})
 rpc('uci','set',{'ubus_rpc_session':sid,'config':'proxy_guard','section':'main','values':values})
 value=rpc('proxy_guard','apply',{'ubus_rpc_session':sid,'confirm_flow':True})
 if value.get('confirmation_required'):
  tx=value['transaction'];end=time.monotonic()+120
  while time.monotonic()<end:
   t=rpc('proxy_guard','setup_info',{'ubus_rpc_session':sid}).get('transaction')or{}
   if t.get('id')==tx['id']and t.get('phase')=='confirming':break
   time.sleep(.5)
  else:raise AssertionError('steady configuration self-check did not reach confirmation')
  rpc('proxy_guard','setup_confirm',{'ubus_rpc_session':sid,'id':tx['id'],'token':tx['token']})
original=None
try:
 manifest=json.loads(Path('/tmp/pg-final-runtime-manifest.json').read_text())
 good(bool(manifest['files']) and all(hashlib.sha256(Path(p).read_bytes()).hexdigest()==h for p,h in manifest['files'].items()),'all installed final package payload hashes match')
 original=rpc('uci','get',{'config':'proxy_guard','section':'main'})['values']
 original={k:v for k,v in original.items()if not k.startswith('.')}
 (D/'original-config.json').write_text(json.dumps(original,indent=2))
 apply({'enabled':'1','mode':'guard','self_heal':'1','resource_monitor':'1',
        'check_mode':'public','proxy_client':'passwall','passwall_watch':'1',
        'passwall_log_watch':'1','client_auto_ports':'1','boot_guard':'0','startup_grace':'0',
        'interfaces':['br-lan'],'sources4':['10.77.0.2/32'],'sources6':['fd77:88::2/128'],
        'local4':['10.77.0.0/24'],'local6':['fd77:88::/64'],'ipv6_protect':'1',
        'public_hb_interval':'4','public_hb_timeout':'3','public_hb_fail':'2'})
 end=time.monotonic()+240
 while time.monotonic()<end:
  s=rpc('proxy_guard','status')
  if s.get('enforcement')=='allowing' and (not s.get('fast_watch',{}).get('enabled') or s.get('fast_watch',{}).get('phase')=='normal') and s.get('supervision',{}).get('state')=='healthy':break
  time.sleep(2)
 else:raise AssertionError('steady baseline unavailable')
 if os.getenv('PG_TEST_STEADY_PCAP')=='1':
  for side,prefix,interface in [('lan',[],'br-lan'),('peer',['ip','netns','exec','pgwan'],'any')]:
   stderr=(D/f'{side}-wire-capture.txt').open('w')
   cmd=prefix+['tcpdump','-n','-i',interface,'-B','4096','-s','192',
               '-w',str(D/f'{side}-wire.pcap'),'port','23456']
   captures.append((subprocess.Popen(cmd,stderr=stderr),stderr))
  time.sleep(.7)
  assert all(proc.poll() is None for proc,_ in captures),'both packet captures must be running'
 probe('four protected flows pass before steady observation')
 baseline=identities();files=persistent();initial_restarts=s['supervision']['restart_count'];started=time.monotonic()
 deadline=started+duration
 next_sample=started
 while time.monotonic()<deadline:
  s=rpc('proxy_guard','status');ids=identities()
  logs={p.name:p.stat().st_size for p in Path('/var/run/proxy-guard').glob('*.jsonl*')if p.is_file()}
  row={'elapsed':time.monotonic()-started,'status':status_view(s),
       'supervision':s.get('supervision',{}),'processes':ids,'logs':logs}
  row['wire_detail']=wire_details()
  row['wire']={name:detail['ok'] for name,detail in row['wire_detail'].items()}
  if not all(row['wire'].values()):
   row['live_after_failure']=status_view(rpc('proxy_guard','status',{'live':True}))
   (D/'nft-at-failure.json').write_text(run(['nft','-j','list','table','inet','proxy_guard']))
  if s.get('enforcement')!='allowing':
   nft=json.loads(run(['nft','-j','list','set','inet','proxy_guard','service_ifaces']))
   row['service_gate_sample']=next((v['set'] for v in nft['nftables'] if 'set' in v),{})
  if s.get('enforcement')=='unverified':
   row['live_checks']=[]
   until=time.monotonic()+8
   while time.monotonic()<until:
    current=rpc('proxy_guard','status',{'live':True})
    row['live_checks'].append(status_view(current))
    if current.get('enforcement')!='unverified':break
    time.sleep(1)
  samples.append(row);(D/'samples.json').write_text(json.dumps(samples,indent=2))
  assert all(row['wire'].values()),row
  assert s.get('enforcement')=='allowing' or (
   s.get('enforcement')=='unverified' and row.get('live_checks') and
   row['live_checks'][-1]['enforcement']=='allowing'),row
  assert s.get('supervision',{}).get('restart_count',0)<=initial_restarts,row
  assert all((ids[k]['pid'],ids[k]['started'])==(baseline[k]['pid'],baseline[k]['started'])for k in baseline),row
  assert persistent()==files,'persistent configuration or boot-rule file was rewritten during steady probes'
  next_sample+=15
  time.sleep(max(0,min(next_sample,deadline)-time.monotonic()))
 probe('four protected flows pass after steady observation')
 good(len(samples)>=duration//20,'steady observation sampled throughout bounded duration')
 unverified=[x for x in samples if x['status']['enforcement']=='unverified']
 good(all(all(x['wire'].values()) for x in samples),'real IPv4/IPv6 TCP and UDP passed at every observation')
 good(all(row['live_checks'][-1]['enforcement']=='allowing' for row in unverified),
      'any unverified display sample was checked again against the live rules')
 result['unverified_display_samples']=len(unverified)
 good(True,'three supervised process identities and recovery counters remained unchanged')
 good(persistent()==files,'no persistent configuration or boot-rule file rewrites during steady probes')
 for name in baseline:
  values=[x['processes'][name]['fds']for x in samples]
  good(max(values)-min(values)<=32,name+' file descriptors stayed within bounded observed range')
 rss=[x['supervision'].get('resources',{}).get('rss_kib')for x in samples];rss=[x for x in rss if isinstance(x,(int,float))]
 good(len(rss)>=len(samples)*.8,'native resource sampler supplied memory observations')
 first=statistics.median(rss[:5]);last=statistics.median(rss[-5:])
 good(last<=first*4+16384,'no large retained-RSS growth in this bounded observation')
 result.update(ok=True,samples=len(samples),rss_kib={'initial_median':first,'final_median':last,'min':min(rss),'max':max(rss)},fd_ranges={k:[min(x['processes'][k]['fds']for x in samples),max(x['processes'][k]['fds']for x in samples)]for k in baseline},limits=['QEMU TCG CPU values are not physical-router performance measurements','Bounded observation does not establish long-term absence of leaks','RSS threshold is a coarse regression guard, not a leak detector'],persistent_files=files)
except Exception:result['error']=traceback.format_exc();print(result['error'],flush=True)
finally:
 for process,stderr in captures:
  try:
   if process.poll() is None:
    process.send_signal(signal.SIGINT)
    process.wait(timeout=10)
  except (OSError,subprocess.TimeoutExpired) as error:
   process.kill()
   process.wait(timeout=2)
   result['ok']=False
   result['capture_error']=str(error)
  finally:
   stderr.close()
 if original is not None:
  try:
   apply(original,restore=True)
   actual=rpc('uci','get',{'config':'proxy_guard','section':'main'})['values']
   assert {k:v for k,v in actual.items()if not k.startswith('.')}==original
   result['original_configuration_restored']=True
  except Exception:result['ok']=False;result['cleanup_error']=traceback.format_exc()
 result['finished']=time.time();(D/'complete.json').write_text(json.dumps(result,indent=2))
raise SystemExit(0 if result['ok'] else 1)
