# Archived x86_64 lab sources for a direct upgrade from 2.0.1-r2 to 2.1.0-r8.
# This sanitized copy has not been run. Use only a disposable, disconnected KVM lab.
# Preflight of 2.0.1-r2 only. No upgrade.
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
assert scene=='pilot' and phase=='transition'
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
 assert all(not text('ip',f,'route','show','default') for f in ['-4','-6'])
 lan.setup()
 hb.start_probe_fixture()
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
def block():
 cred=hb.wait(hb.uuid_value,22)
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
try:
 pilot()
 print('FINISHED',scene,phase,flush=True)
except BaseException:
 print('FAILED',brief(),flush=True)
 raise
