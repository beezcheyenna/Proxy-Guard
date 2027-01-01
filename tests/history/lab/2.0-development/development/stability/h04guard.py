if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pw import *
import gzip
def content(file):
 try:return Path(file).read_text().strip()
 except OSError:return None
def clock(tag):
 b=now()
 uc=json.loads(run('ucode','-e',"print(sprintf('%J',clock(true)))"))
 row=dict(tag=tag,t=b,wall=time.time(),monotonic=now(),boottime=time.clock_gettime(time.CLOCK_BOOTTIME),uptime=float(content('/proc/uptime').split()[0]),ucode=uc,fast=read('fast.json').get('updated_uptime'),path=read('pw-decision.json').get('updated'))
 line('clock.jsonl',row)
 return row
def simulate():
 # Run isolated read-only Lua in the same guest. Source, listener and snapshot are the installed ones.
 source=r"""
 package.path='/usr/lib/?.lua;'..package.path
 local fs=require 'nixio.fs'
 local json=require 'luci.jsonc'
 local path=require 'proxy-guard.passwall-path'
 local w=require 'proxy-guard.worker'
 local seen={}
 local function find(f,n)
  if not debug or not debug.getupvalue or seen[f] then return nil end
  seen[f]=true
  for i=1,128 do
   local key,v=debug.getupvalue(f,i)
   if not key then break end
   if key==n then return v end
   if type(v)=='function' then local x=find(v,n);if x then return x end end
  end
 end
 local fn=find(w.status,'fast_state') or find(w.tick,'fast_state')
 local method='installed-closure'
 if not fn then
  local src=assert(fs.readfile('/usr/lib/proxy-guard/worker.lua'))
  local code=assert(src:match('(local function fast_state%(.-\nend)\n'))
  fn=assert(loadstring(code..'\nreturn fast_state'))()
  method='installed-extracted'
 end
 local root='/var/run/proxy-guard/'
 local f=json.parse(assert(fs.readfile(root..'fast.json')))
 local s=json.parse(assert(fs.readfile(root..'status.json')))
 local d=json.parse(fs.readfile(root..'pw-decision.json') or '{}')
 local c=s.fast_config or {}
 local p={epoch=d.epoch}
 local rows={}
 os.remove=function()return false end
 local function ignored() return false end
 for _,delta in ipairs({0,1,3,4,5,6,9,60,119,120,149,150,200}) do
  local verdict=fn(s.config_stamp,f,f.updated_uptime+delta)
  local path_ok=nil
  if d.updated and c.passwall_path then path_ok=path.sync(c,p,d.updated+delta,ignored,ignored) end
  rows[#rows+1]={delta=delta,fast=verdict~=nil,path=path_ok}
 end
 print(json.stringify({method=method,rows=rows,path_mode=c.passwall_path,baseline_updated=d.updated,fast_updated=f.updated_uptime,closed=d.closed}))
 """
 return json.loads(run('lua','-e',source))
O=E
labels=('tcp4','tcp6','udp4','udp6')
target4='9.9.9.9';target6='2001:4860:99::9'
def peer(*cmd):
 return run('ip','netns','exec','pgwan','nft',*cmd)
def counters():
 return {s['counter']['name']:s['counter']['packets'] for s in json.loads(peer('-j','list','table','inet','test_arrivals'))['nftables']if 'counter' in s}
def addmeter():
 text='table inet test_arrivals {\n'
 for k in labels:
  for iface in ('lo','pgwan1'):
   text+=' counter '+iface+'_'+k+' {}\n'
 text+=' chain input { type filter hook input priority -399; policy accept;\n'
 for family,target,suffix in [('ip',target4,'4'),('ip6',target6,'6')]:
  for proto in ['tcp','udp']:
   for iface in ('lo','pgwan1'):
    text+=' iifname "%s" %s daddr %s %s dport 23456 counter name %s_%s%s\n'%(iface,family,target,proto,iface,proto,suffix)
 text+=' }\n}\n'
 (O/'meter.nft').write_text(text)
 peer('-f',str(O/'meter.nft'))

def wires():
 source=r'''
import socket,threading,os,time,concurrent.futures,json
from pathlib import Path as P
assert P('/etc/pgvm-fixture').is_file()
def one(z):
 fam,proto=z;t=time.clock_gettime(time.CLOCK_BOOTTIME)
 try:
  with socket.socket(socket.AF_INET if fam==4 else socket.AF_INET6, socket.SOCK_DGRAM if proto=='udp'else socket.SOCK_STREAM)as c:
   c.bind(('10.77.0.2' if fam==4 else 'fd77:88::2',0))
   c.settimeout(.16)
   c.connect(('9.9.9.9'if fam==4 else '2001:4860:99::9',23456))
   b=os.urandom(12);c.sendall(b);ok=c.recv(48)==b
 except OSError:ok=False
 return [t,proto+str(fam),ok,time.clock_gettime(time.CLOCK_BOOTTIME)]
stop=time.monotonic()+23
with concurrent.futures.ThreadPoolExecutor(max_workers=4)as ex:
 while time.monotonic()<stop:
  print(json.dumps(list(ex.map(one,[(f,p)for f in (4,6) for p in ('tcp','udp')]))),flush=True)
  time.sleep(.035)
'''
 with (E/'streams.jsonl').open('w') as out:
  return sp.Popen(['ip','netns','exec','pglan','python3','-B','-c',source],stdout=out)

def test():
 import native_guarded_suspend as nv,shutil
 assert os.geteuid()==0 and Path(nv.HOOK).is_file() and os.access(nv.HOOK,os.X_OK)
 assert run('uci','get','proxy_guard.main.enabled').strip()=='0'
 nv.command(nv.HOOK,'suspend');nv.command(nv.HOOK,'resume')
 assert not (text('clock-epoch') or '').startswith('pending:')
 nv.command(nv.INIT,'suspend','mem',expected=1)
 import fcntl
 with open('/var/run/fw4.lock','a') as mutex:
  fcntl.flock(mutex,fcntl.LOCK_EX)
  nv.command(nv.HOOK,'suspend')
 source=Path('/usr/lib/proxy-guard/fast-watch.uc').read_text()
 off=source.index("let device=open(power,'w');")
 end=source.index('exit(sent && closed ? 0 : 1);',off)+len('exit(sent && closed ? 0 : 1);')
 for sink,code in [('/dev/null',0),('/dev/full',1)]:
  fragment="import { open } from 'fs'; let target='mem', power='"+sink+"';\n"+source[off:end]
  nv.command('ucode','-e',fragment,expected=code)
  line('io-test.jsonl',dict(path=sink,expected=code,passed=True))
 if label in ('pm','pmcancel'):
  for file in ('functions','pm-functions'):
   dest=Path('/usr/lib/pm-utils')/file
   assert not dest.exists()
   shutil.copyfile(Path('/mnt/pg-evidence')/file,dest)
  (E/'runner.sh').write_text('''#!/bin/sh
STASHNAME=pglab
. /usr/lib/pm-utils/pm-functions
mkdir -p "$STORAGEDIR" || exit 1
LOGGING=true
if [ "$1" = suspend ];then
 run_hooks sleep suspend
else
 run_hooks sleep resume reverse
fi
''')
 cfg={}
 if Path('/proc/config.gz').exists():
  cfg=[z for z in gzip.open('/proc/config.gz','rt').read().splitlines() if any(k in z for k in ('CONFIG_PM_SLEEP','CONFIG_SUSPEND','CONFIG_ACPI_SLEEP','CONFIG_RTC_CLASS'))]
 cap=dict(kernel=run('uname','-r').strip(),model=content('/sys/class/dmi/id/product_name'),state=content('/sys/power/state'),modes=content('/sys/power/mem_sleep'),rtc=Path('/sys/class/rtc/rtc0/wakealarm').exists(),support=os.getenv('PG_QMP_WAKEUP'),config=cfg)
 dump('power.json',cap)
 event('capabilities',**cap)
 before=clock('before-setup')
 nftkey='passwall.@global_forwarding[0].use_nft'
 initial=run('uci','-q','get',nftkey,check=False).strip()
 if initial!='1':
  run('uci','set',nftkey+'=1')
  run('uci','commit','passwall')
  run('/etc/init.d/passwall','restart')
  time.sleep(3)
 event('nft-config',prior=initial,current=run('uci','get',nftkey).strip())
 prep()
 healthy=clock('verified-active');sample('verified-active')
 flow(True,'precondition')
 first=simulate()
 dump('simulation.json',first)
 assert first['rows'][0]['fast']
 result=dict(capability=cap,initial=before,live=healthy,simulation=first,suspended=False)
 # Only the guest exposes this state here. Host-side driver must confirm guest-specific QMP wake support first.
 if 'mem' in (cap['state'] or '').split() and 'deep' in (cap['modes'] or '') and cap['support']=='1':
  if '[deep]' not in cap['modes']:Path('/sys/power/mem_sleep').write_text('deep\n')
  addmeter();probe=wires();time.sleep(2)
  prewire=counters();dump('prewire.json',prewire)
  assert all(prewire['lo_'+z]>0 and prewire['pgwan1_'+z]==0 for z in labels)
  hook='/usr/lib/proxy-guard/fast-watch.uc'
  assert label in ['hook','managed','pm','cancel','reject','error','pmcancel']
  os.sync()
  import datetime
  def gate():
   table=json.loads(run('nft','-j','list','set','inet','proxy_guard','resume_times'))['nftables']
   meta=next(f['set'] for f in table if f.get('set'))
   if not meta.get('elem'):return []
   return [datetime.datetime.fromisoformat(x).replace(tzinfo=datetime.timezone.utc).timestamp() for x in meta['elem'][0]['range']]
  def measure():
   return {'wall':time.time(),'mono':time.monotonic(),'boot':time.clock_gettime(time.CLOCK_BOOTTIME),'epoch':text('clock-epoch'),'last_health':read('status.json').get('last_probe_id'),'fast':read('fast.json').get('phase')}
  def fresh():
   g=gate()
   return g if g and g[1]-time.time()>1.5 else None
  g=until(fresh,15,'fresh permit',.025)
  pre=measure()
  halt=threading.Event()
  def observe():
   last=''
   while not halt.is_set():
    current=text('clock-epoch')
    if last!=current:
     last=current
     line('epochs.jsonl',measure())
    time.sleep(.003)
  monitor=threading.Thread(target=observe,daemon=True)
  monitor.start()
  if label in ('pm','pmcancel'):
   run('sh',str(E/'runner.sh'),'suspend')
   assert not gate() and nv.epoch().startswith('pending:sleep:')
   if label=='pm':
    with open('/sys/power/state','wb',buffering=0)as dev:assert dev.write(b'mem\n')==4
   else:
    time.sleep(1.3);assert not gate()
   run('sh',str(E/'runner.sh'),'resume')
   assert not nv.epoch().startswith('pending:sleep:')
  elif label=='error':
   # Only in a disposable virtual machine. A read-only fixture refuses the power write.
   assert Path('/.proxy-guard-test-root').is_file() and E.is_mount()
   src=E/'fake-power-state'
   src.write_text('freeze mem disk\n')
   run('mount','-o','bind',str(src),'/sys/power/state')
   try:
    run('mount','-o','remount,bind,ro',str(src),'/sys/power/state')
    nv.command(nv.INIT,'suspend','mem',expected=1)
    assert src.read_text()=='freeze mem disk\n' and nv.epoch()!=pre['epoch']
   finally:run('umount','/sys/power/state')
  elif label=='reject':
   fail=E/'fail';fail.mkdir()
   dummy=fail/'nft';dummy.write_text('#!/bin/sh\necho invoked > /mnt/pg-evidence/revoke-failed\nexit 1\n');dummy.chmod(0o755)
   x=sp.run([nv.HOOK,'suspend'],env=dict(os.environ,PATH=str(fail)+':'+os.environ['PATH']),timeout=6)
   assert x.returncode!=0 and (E/'revoke-failed').exists() and nv.epoch()==pre['epoch']
   nv.exercise('reject')
  else:
   nv.exercise(label)
  post=measure()
  after_gate=gate()
  result.update(suspended=label in ['managed','hook','pm'],pre=pre,post=post,window=g,after=after_gate,slept=post['boot']-pre['boot']-post['mono']+pre['mono'],remaining=g[1]-post['wall'])
  dump('timing.json',result)
  nft('after-suspend')
  time.sleep(3)
  sample('awake');save_call('awake')
  stable('online')
  flow(True,'after-recheck')
  result['verified']=time.clock_gettime(time.CLOCK_BOOTTIME)
  assert probe.wait(54)==0
  postwire=counters();dump('postwire.json',postwire)
  result['delta']={k:v-prewire[k]for k,v in postwire.items()}
  assert not any(v for k,v in postwire.items() if k.startswith('pgwan1'))
  assert post['epoch']!=pre['epoch'] or label=='reject'
  assert nv.epoch().startswith('resume:')
  assert not result['suspended'] or result['slept']>.001
  assert result['suspended'] or abs(result['slept'])<.001
  halt.set();monitor.join(1)
  return result
 raise AssertionError('S3 unavailable')
run_case(test)
