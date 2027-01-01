# Archived x86_64 lab sources for a direct upgrade from 2.0.1-r2 to 2.1.0-r8.
# This sanitized copy has not been run. Use only a disposable, disconnected KVM lab.
# Active schedule during the upgrade.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')
if __name__ != '__main__':
    raise SystemExit('This historical entry point must not be imported.')
from pathlib import Path as _Path
if not all(_Path(p).is_file() for p in ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a prepared, disposable guest with no external network.')
import hashlib,json,os,shutil,signal,subprocess as sp,sys,time,uuid,traceback
from pathlib import Path as P
import native_heartbeat_api as hb
import heartbeat_network_fixture as lan
assert P('/etc/pgvm-fixture').is_file() and P('/.proxy-guard-test-root').is_file()
stage=P('/mnt/pg-test'); out=P('/mnt/pg-evidence')
assert stage.is_mount() and out.is_mount()
scene,phase=sys.argv[1:]
assert scene=='window' and phase in ('transition','recovery')
apk=shutil.which('apk') is not None
name='luci-app-proxy-guard'; conf=P('/etc/config/proxy_guard')
def save(k,v):(out/k).write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
def sha(p):return hashlib.sha256(P(p).read_bytes()).hexdigest()
def check(ok,what):
 if not ok:raise AssertionError(what)
 print('PASS',what,flush=True)
def command(*args,check=True,timeout=40):
 r=sp.run([str(a) for a in args],capture_output=True,text=True,timeout=timeout)
 if check and r.returncode:raise RuntimeError((args[0],r.returncode,r.stderr[-240:]))
 return r
def text(*a):return command(*a).stdout.strip()
def install(part):
 f,=list((stage/part).glob('*.'+('apk' if apk else 'ipk')))
 keys=P('/tmp/direct-keys')
 if apk:
  keys.mkdir(exist_ok=True)
  if part=='old':shutil.copyfile(stage/'proxy-guard-local.pem',keys/'proxy-guard-local.pem')
  check(sha(keys/'proxy-guard-local.pem')=='62c7251e6bfb28d670ea9056690a3d1bc08de2178c02556bdf6e23dee5b10494','release public key')
  args=['apk','--no-network','--repositories-file','/dev/null','--keys-dir',keys]
  check(command(*args,'verify',f,check=False).returncode==0,part+' apk verified with 2.0.1 key')
  args+=['add',f]
 else:args=['opkg','install',f]
 start=time.monotonic()
 r=command(*args,check=False,timeout=190)
 end=time.monotonic()
 (out/(part+'-installer.txt')).write_text(r.stdout+r.stderr)
 save(part+'-time.json',{'file':f.name,'sha':sha(f),'start':start,'end':end,'rc':r.returncode})
 check(r.returncode==0,part+' installed '+f.name)
 return start,end
def brief():
 try:
  row=hb.state()
  return {k:row.get(k) for k in ('enabled','enforcement','phase','version','package_release','firewall_present','sources4','sources6','check_mode')}
 except Exception:return {}
def expect(version,rev,enforcement,timeout=75):
 end=time.monotonic()+timeout
 while time.monotonic()<end:
  row=brief()
  if row.get('version')==version and row.get('package_release')==rev and row.get('enforcement')==enforcement:
   print('STATUS',row,flush=True)
   return row
  time.sleep(.55)
 raise AssertionError((version,rev,enforcement,row))
def snapshot():
 return {k:sha('/etc/config/'+k) for k in ['firewall','network','dhcp']}
def setup_network():
 from socket import socket,AF_INET,SOCK_STREAM
 def loopback_ready():
  try:
   with socket(AF_INET,SOCK_STREAM) as s:s.bind(('127.0.0.1',0))
   return json.loads(text('ubus','call','network.interface.loopback','status')).get('up',False)
  except Exception:return False
 t=time.monotonic()
 hb.wait(loopback_ready,60)
 save(phase+'-loopback.json',{'at':time.monotonic(),'wait':time.monotonic()-t})
 assert all(not text('ip',f,'route','show','default') for f in ['-4','-6'])
 if phase=='transition':
  offload={k:command('uci','-q','get','firewall.@defaults[0].'+k,check=False).stdout.strip() for k in ['flow_offloading','flow_offloading_hw']}
  save('factory-offload.json',offload)
  if any(v in ('1','true','yes','on') for v in offload.values()):
   print('LAB PRECONDITION: disable flow offloading before taking guest baseline',flush=True)
   for k in offload:text('uci','set','firewall.@defaults[0].'+k+'=0')
   text('uci','commit','firewall')
 lan.setup()
 hb.start_probe_fixture()
 if phase=='transition' and 'ImmortalWrt' in P('/etc/openwrt_release').read_text() and not command('uci','-q','get','uhttpd.main.listen_https',check=False).stdout.strip():
  print('LAB PRECONDITION: enable isolated loopback HTTPS for local API before old package install',flush=True)
  for key,file in [('cert','cert.pem'),('key','key.pem')]:
   dst=P('/etc/qa-direct-'+file)
   shutil.copyfile(hb.ROOT/file,dst);dst.chmod(0o600)
   text('uci','set','uhttpd.main.'+key+'='+str(dst))
  text('uci','add_list','uhttpd.main.listen_https=127.0.0.1:443')
  text('uci','commit','uhttpd')
  text('/etc/init.d/uhttpd','restart')
  def ready_local():
   with socket(AF_INET,SOCK_STREAM) as s:
    s.settimeout(.7)
    return s.connect_ex(('127.0.0.1',443))==0
  hb.wait(ready_local,35)
 if 'ImmortalWrt' in P('/etc/openwrt_release').read_text():
  save(phase+'-lab-https.json',{'listen':command('uci','-q','get','uhttpd.main.listen_https',check=False).stdout.strip(),'uhttpd':sha('/etc/config/uhttpd')})
def echoes(allow=True):
 for i in range(5 if allow else 1):
  x=command('ip','netns','exec','hblan','python3','-B','-c',"""import concurrent.futures as cf,heartbeat_network_fixture as h,json
with cf.ThreadPoolExecutor(4) as pool:print(json.dumps(list(pool.map(lambda q:h.probe(*q),[('4','tcp'),('4','udp'),('6','tcp'),('6','udp')]))))""")
  res=json.loads(x.stdout)
  if res==[allow]*4:break
  time.sleep(.8)
 check(res==[allow]*4,'4-way echoes '+str(res))
def configure():
 now=time.time()
 options=dict(enabled='1',setup_complete='1',mode='guard',check_mode='web',proxy_client='auto',client_auto_ports='0',passwall_watch='0',boot_guard='0',socks_port='19080',interval='5',startup_grace='0',public_hb_timeout='6',timeout='4',fail_threshold='1',recover_threshold='1',exit_check='0',self_heal='0',api_enabled='1',api_default_seconds='240',api_max_seconds='600',udp_check='0',ipv6_protect='1',schedule_enabled='1',schedule_repeat='daily',schedule_utc_offset='+00:00',schedule_start=time.strftime('%H:%M:%S',time.gmtime(now+7200)),schedule_end=time.strftime('%H:%M:%S',time.gmtime(now+9000)))
 lists=dict(interfaces=['hb-in'],sources4=['198.19.231.0/24'],sources6=['2001:db8:231::/64'],local4=['198.19.231.0/24'],local6=['fd00::/64'],proxy_ports=['19080'],targets=['https://web-one.test/generate_204|204','https://web-two.test/generate_204|204'])
 for k,vs in lists.items():
  key='proxy_guard.main.'+k
  command('uci','-q','delete',key,check=False)
  for v in vs:text('uci','add_list',key+'='+v)
 hb.uci(options)
 hb.confirm_change(timeout=75)
 expect('2.0.1',2,'allowing')
 for k in ('schedule_enabled','schedule_start','schedule_end','public_hb_timeout','socks_port'):
  check(text('uci','get','proxy_guard.main.'+k)==options[k],'saved '+k)
 echoes()
def before():
 check(not conf.exists(),'clean base')
 setup_network()
 baseline=snapshot()
 install('old')
 expect('2.0.1',2,'off')
 configure()
 check(snapshot()==baseline,'unchanged network, dhcp, firewall')
 return baseline
def wait_api():
 import socket
 started=time.monotonic()
 while True:
  cred=hb.uuid_value()
  try:
   status,body=hb.http_api(cred,'status') if cred else (0,{})
   verdict=str(status)
  except Exception as e: verdict=type(e).__name__+': '+str(getattr(e,'reason',''))[:65]
  with (out/(phase+'-api-ready.jsonl')).open('a') as f:
   print(json.dumps(dict(at=time.monotonic(),elapsed=time.monotonic()-started,result=verdict,uhttpd=bool(command('pidof','uhttpd',check=False).stdout.strip()))),file=f)
  if verdict=='200':return cred
  if time.monotonic()-started>65:raise AssertionError('no local HTTPS status '+verdict)
  time.sleep(.4)
def block():
 cred=wait_api()
 ident=str(uuid.uuid4())
 resp=hb.call(cred,'block',{'request_id':ident,'seconds':300})
 check(resp.get('ok'),'issued API block')
 hb.wait(lambda:brief().get('enforcement')=='blocked',30)
 echoes(False)
 req=readreq(ident)
 return (cred,ident,req)
def readreq(ident):
 return next(r for r in json.loads(P('/var/run/proxy-guard/api-requests.json').read_text())['items'] if r['id']==ident)
def pilot():
 before()
 cred,ident,req=block()
 check(hb.call(cred,'cancel',{'request_id':ident}).get('ok'),'cancelled')
 expect('2.0.1',2,'allowing')
 echoes()
def config_hashes():
 return dict(config=sha(conf),export=hashlib.sha256(text('uci','export','proxy_guard').encode()).hexdigest(),network=snapshot(),confirmed=sha('/etc/proxy-guard/setup/confirmed') if P('/etc/proxy-guard/setup/confirmed').is_file() else None)
def validation(expected,mode='guard'):
 current=config_hashes(); save(phase+'-hashes.json',current)
 check(current['network']==expected['network'],'network firewall dhcp unchanged')
 check(current['export']==expected['export'],'complete UCI export preserved')
 check(current['config']==expected['config'],'exact config file preserved')
 check(conf.stat().st_mode & 0o777==0o600,'config 0600')
 issued={p.name:sha(p) for p in P('/etc/config').glob('proxy_guard*') if p.is_file()}
 save(phase+'-sidecars.json',issued)
 check(not P('/etc/proxy-guard/setup/pending.json').exists(),'no pending change')
 check(text('uci','get','proxy_guard.main.mode')==mode,'mode '+mode)
 versions=text('apk','--no-network','list','--installed',name) if apk else text('opkg','status',name)
 check(('2.1.0-r8' if apk else '2.1.0-8') in versions,'registered target version')
 check(text('/usr/libexec/proxy-guard-core','check')=='2.1.0','running core')
 check(text('lua','-e',"local n=require'proxy_guard_native';assert(type(n.https_batch)=='function');print(n.version)")=='2.1.0','loaded Lua native bindings')
 check(text('ucode','-e','let n=require("proxy_guard_observe");print(n.version)')=='2.1.0','loaded ucode module')
 manifest=json.loads((stage/('apk.json' if apk else 'ipk.json')).read_text())[name]['files']
 bad=[k for k,h in manifest.items() if k!='etc/config/proxy_guard' and (not P('/'+k).is_file() or sha('/'+k)!=h)]
 check(not bad,'installed payload matched '+str(len(manifest))+' entries except custom config, diff '+str(bad[:8]))
 check(all(P('/etc/rc.d/'+z).is_symlink() for z in ['S18proxy-guard','K10proxy-guard','S17proxy-guard-setup','K09proxy-guard-setup']),'startup links')
 if scene!='disabled':check(command('/etc/init.d/proxy-guard','running',check=False).returncode==0,'service running')
 if mode=='guard':
  check(brief()['firewall_present'] and command('nft','list','table','inet','proxy_guard',check=False).returncode==0,'guard rules present')
  check(text('uci','get','proxy_guard.main.schedule_enabled')=='1','schedule enabled')
  check(text('uci','get','proxy_guard.main.public_hb_timeout')=='6','custom timeout')
  check(text('uci','get','proxy_guard.main.sources4')=='198.19.231.0/24' and text('uci','get','proxy_guard.main.sources6')=='2001:db8:231::/64','custom dual stack scope')
 else:
  check(not brief()['firewall_present'],'no unexpected rules')
 save(phase+'-status.json',brief())
def lightup(which):
 return sp.Popen(['ip','netns','exec','hbwan' if which=='out' else 'hblan','python3','-Bu',str(stage/'wire.py'),which],stdout=sp.PIPE,stderr=sp.STDOUT,text=True)
def start_capture():
 probes=[lightup(d) for d in ['in','out']]
 for p in probes:check(p.stdout.readline().strip()=='ready','packet observer ready')
 return probes
def finish_capture(probes):
 for p in probes:
  p.terminate()
  info=p.communicate(timeout=5)[0].strip()
  print('capture',info)
  check(p.returncode==0 and info.endswith(', 0)'),'observer zero reported drops')
def counts(start,end,tag):
 res={}
 for side in ['in','out']:
  data={k:[] for k in ('4tcp','4udp','6tcp','6udp')}
  for line in (out/('wire-'+side+'.tsv')).read_text().splitlines():
   t,label,source=line.split()
   if start<=float(t)<=end:data[label].append(float(t))
  res[side]={k:len(v) for k,v in data.items()}
  if side=='in':res['max_gap_ms']=round(1000*max(max(y-x for x,y in zip([start]+v,v+[end])) for v in data.values()),3)
 res.update(start=start,end=end,elapsed_ms=round(1000*(end-start),3)); save(tag+'-samples.json',res)
 print(tag,res,flush=True)
 return res
def upgrade():
 if scene in ('monitor','disabled'):return passive()
 before()
 old_version=text('apk','--no-network','list','--installed',name) if apk else text('opkg','status',name)
 check(('2.0.1-r2' if apk else '2.0.1-2') in old_version,'source version')
 probes=start_capture()
 t=time.monotonic()
 echoes(True);time.sleep(.25)
 calibration=counts(t,time.monotonic(),'warm')
 check(min(calibration['out'].values())>0,'all four flows seen in receiving namespace')
 if scene=='apiblock':
  cred,ident,previous=block()
 elif scene=='window':
  now=int(time.time())
  hb.apply(dict(schedule_enabled='1',schedule_repeat='daily',schedule_utc_offset='+00:00',schedule_start=time.strftime('%H:%M:%S',time.gmtime(now-100)),schedule_end=time.strftime('%H:%M:%S',time.gmtime(now+40))))
  expect('2.0.1',2,'blocked',22)
  check('schedule' in hb.state().get('block_reasons',[]),'scheduled block active before direct upgrade')
  echoes(False)
 elif scene=='outage':
  hb.mode.update({'web-one':'deny','web-two':'deny'})
  expect('2.0.1',2,'blocked')
  echoes(False)
 saved=config_hashes()
 save('original.json',saved)
 hold=scene!='healthy'
 pump=lightup('send')
 try:
  t0=time.monotonic()
  time.sleep(.6)
  check(pump.poll()==None,'live probe')
  started,ended=install('new')
  expect('2.1.0',8,'blocked' if hold else 'allowing',95)
  if hold:echoes(False)
  time.sleep(.6)
  t1=time.monotonic()
 finally:
  pump.terminate();pump.wait(timeout=5)
  time.sleep(.3);finish_capture(probes)
 during=counts(started,ended,'transaction')
 overall=counts(t0,t1,'covered')
 check(min(during['in'].values())>=3,'all protocols exercised during transaction')
 if hold:
  check(sum(overall['out'].values())==0,'no test packets delivered while blocked')
 validation(saved)
 if scene=='window':
  check('schedule' in hb.state().get('block_reasons',[]) and time.time()<now+40,'original active schedule retained and enforced')
  save('window.json',dict(planned_end=now+40,blocked_after_upgrade=time.time()))
 if scene=='apiblock':
  req=readreq(ident)
  check(hb.uuid_value()==cred and req['owner']==previous['owner'] and req['until_uptime']==previous['until_uptime'],'retained block identity and original deadline')
  check(wait_api()==cred,'same local API available after upgrade')
  check(hb.call(cred,'cancel',{'request_id':ident}).get('ok'),'cancel block after upgrade')
 if scene=='outage':hb.mode.update({'web-one':'good','web-two':'good'})
 expect('2.1.0',8,'allowing',95)
 if scene=='window':
  check(time.time()>=now+40,'automatic release at or after end of configured time window')
  save('released.json',dict(recovered_at=time.time(),planned_end=now+40))
 echoes(True)
 check(config_hashes()['config']==saved['config'],'settings unchanged after resume')
def passive():
 check(not conf.exists(),'clean')
 snap=snapshot()
 install('old')
 expect('2.0.1',2,'off')
 if scene=='monitor':
  hb.uci({'setup_complete':'1','mode':'monitor','enabled':'1','socks_port':'11171','public_hb_timeout':'6','passwall_watch':'0','boot_guard':'0'})
  hb.confirm_change(timeout=65)
  hb.wait(lambda:brief().get('enabled'),40)
 saved=config_hashes()
 check(snap==saved['network'],'original network')
 save('original.json',saved)
 install('new')
 row=expect('2.1.0',8,'off')
 check(row['enabled']==(scene=='monitor'),'preserved enabled state')
 validation(saved,'monitor')
def recover():
 old=json.loads((out/'original.json').read_text())
 if scene in ('monitor','disabled'):
  row=expect('2.1.0',8,'off')
  check(row['enabled']==(scene=='monitor'),'preserved enabled state')
  return validation(old,'monitor')
 check(snapshot()==old['network'],'persistent network settings')
 setup_network()
 expect('2.1.0',8,'allowing',115)
 echoes(True)
 validation(old)
 cred,ident,request=block()
 check(hb.call(cred,'cancel',{'request_id':ident}).get('ok'),'cancel test block after reboot')
 expect('2.1.0',8,'allowing')
 echoes(True)
try:
 if scene=='pilot':pilot()
 elif phase=='transition':upgrade()
 else:recover()
 print('FINISHED',scene,phase,flush=True)
except BaseException:
 print('FAILED',brief(),flush=True)
 raise
