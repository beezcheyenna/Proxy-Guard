#!/usr/bin/env python3
"""Actual OpenWrt RPC/UCI setup acceptance; only in a disposable offline VM."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from pathlib import Path
import argparse,concurrent.futures,fcntl,json,os,subprocess,time,traceback
assert os.geteuid()==0 and Path('/etc/pgvm-fixture').is_file() and Path('/etc/openwrt_release').is_file(), 'isolated OpenWrt VM required'
parser=argparse.ArgumentParser();parser.add_argument('--round',type=int,choices=(1,2),default=1);parser.add_argument('--output',default='/mnt/pg-evidence/native-setup.json');args=parser.parse_args()
O=Path(args.output);checks=[];result={'round':args.round,'checks':checks,'ok':False}
def record():
 O.write_text(json.dumps(result,indent=2))
def good(value,name):
 assert value,name
 checks.append(name);record();print('PASS',name,flush=True)
def run(argv,**kw):
 p=subprocess.run(argv,capture_output=True,text=True,timeout=kw.pop('timeout',35),**kw)
 assert p.returncode==0,(argv[:3],p.returncode,(p.stdout+p.stderr)[-1200:])
 return p.stdout
def call(obj,method,payload=None,accept=True):
 p=subprocess.run(['ubus','-t','15','call',obj,method,json.dumps(payload or {})],capture_output=True,text=True,timeout=20)
 try:value=json.loads(p.stdout) if p.stdout.strip() else {}
 except ValueError:raise AssertionError((method,p.returncode,p.stdout[-500:],p.stderr[-500:]))
 if accept:assert p.returncode==0 and value.get('ok',True)!=False,(method,value)
 return value
def wait(fn,label,seconds=110):
 end=time.monotonic()+seconds;last=None
 while time.monotonic()<end:
  last=fn()
  if last:return last
  time.sleep(.5)
 raise AssertionError(label+' '+str(last))
def login():
 auth=json.loads(Path(os.environ.get('PG_TEST_LOGIN','/tmp/pg-browser21-login.json')).read_text())
 return call('session','login',{'username':'root','password':auth['password']})['ubus_rpc_session']
def stage(values,owner=None):
 call('uci','set',{'ubus_rpc_session':owner or sid,'config':'proxy_guard','section':'main','values':values})
def info(owner=None):
 return call('proxy_guard','setup_info',{'ubus_rpc_session':owner or sid})
def apply(values,owner=None):
 owner=owner or sid;stage(values,owner)
 return call('proxy_guard','apply',{'ubus_rpc_session':owner,'confirm_flow':True})
def confirming(owner=None):
 value=info(owner).get('transaction') or {}
 return value if value.get('phase')=='confirming' else None
def transaction_rpc(method,payload):
 deadline=time.monotonic()+12
 while True:
  try:
   return call('proxy_guard',method,payload)
  except AssertionError as error:
   detail=error.args[0] if error.args else None
   if not isinstance(detail,tuple) or len(detail)!=2 or detail[0]!=method or not isinstance(detail[1],dict):
    raise
   if detail[1].get('error')!='setup_transaction_busy':
    raise
   with O.with_suffix('.contention.jsonl').open('a') as log:
    log.write(json.dumps({'method':method,'uptime':time.monotonic(),'response':detail[1]})+'\n')
   if time.monotonic()>=deadline:
    raise
   time.sleep(.2)
def finish(tx,method='setup_confirm',owner=None):
 return transaction_rpc(method,{'ubus_rpc_session':owner or sid,'id':tx['id'],'token':tx['token']})
def off():
 apply({'enabled':'0'})
 wait(lambda:not info().get('transaction'),'explicit off failed',30)
 wait(lambda:call('proxy_guard','status').get('enforcement')=='off','off rules not restored',30)
def trial():
 r=apply({'enabled':'1','mode':'monitor','exit_check':'0','expected_exit4':'','passwall_watch':'0','boot_guard':'0','schedule_enabled':'0'})
 assert r.get('confirmation_required') is True,r
 return wait(lambda:confirming(),'runtime self-check failed to enter confirmation')
def save_contention():
 config=Path('/etc/config/proxy_guard')
 confirmed=Path('/etc/proxy-guard/setup/confirmed')
 journal=confirmed.with_name('pending.json')
 assert not journal.exists() and config.read_bytes()==confirmed.read_bytes()
 baseline=config.read_bytes()
 stage({'enabled':'0','interval':'37'})
 query={'ubus_rpc_session':sid,'config':'proxy_guard','section':'main'}
 draft=call('uci','get',query)['values']
 request={'ubus_rpc_session':sid,'confirm_flow':True}
 assert draft['enabled']=='0' and draft['interval']=='37'
 with open('/var/lock/proxy-guard-setup.lock','a') as held:
  fcntl.flock(held,fcntl.LOCK_EX)
  start=time.monotonic()
  denied=call('proxy_guard','apply',request,False)
  elapsed=time.monotonic()-start
  assert denied=={'ok':False,'error':'setup_transaction_busy'},denied
  assert not journal.exists() and config.read_bytes()==confirmed.read_bytes()==baseline
  assert call('uci','get',query)['values']==draft
  good(1.9<=elapsed<10,'prolonged setup contention leaves the draft and live configuration intact')
  with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
   start=time.monotonic()
   save=pool.submit(call,'proxy_guard','apply',request,False)
   time.sleep(.35)
   waiting=not save.done()
   fcntl.flock(held,fcntl.LOCK_UN)
   reply=save.result(timeout=15)
   result['lock_wait']={'busy_seconds':elapsed,'released_seconds':time.monotonic()-start}
   assert waiting and reply['ok'] and not reply['confirmation_required'],reply
  assert not journal.exists() and config.read_bytes()==confirmed.read_bytes()
  good(run(['uci','get','proxy_guard.main.interval']).strip()=='37',
       'one apply survives a briefly held setup lock without a resubmission')

def concurrent_commits():
 # The observer and RPCs share a lock. CLI commits need not take it.
 # Inject the second commit at exact points without timing any sleeps.
 config=Path('/etc/config/proxy_guard')
 journal=Path('/etc/proxy-guard/setup/pending.json')
 confirmed=journal.with_name('confirmed')
 def update(enabled,interval):
  for name,value in [('mode','monitor'),('setup_complete',1),('enabled',enabled),('interval',interval)]:
   run(['uci','set',f'proxy_guard.main.{name}={value}'])
  run(['uci','commit','proxy_guard'])
 def observe(code):
  return json.loads(run(['lua','-'],input="""package.path='/usr/lib/?.lua;'..package.path
local json=require 'luci.jsonc'
local setup=require 'proxy-guard.setup'
"""+code))
 def reconcile(latest):
  settled=observe("print(json.stringify(setup.observe()))")
  assert settled['ok'] and not settled.get('confirmation_required'),settled
  assert not journal.exists() and config.read_bytes()==confirmed.read_bytes()==latest
 with open('/var/lock/proxy-guard-setup.lock','a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  for index,phase in enumerate(('preflight','rollback','success','off')):
   before=confirmed.read_bytes()
   assert config.read_bytes()==before and not journal.exists()
   update(int(phase!='off'),17)
   interval=27+index
   response=observe("local phase,interval='"+phase+"',"+str(interval)+"\n"+"""
local preflight=require 'proxy-guard.preflight'
local core=require 'proxy-guard.core'
local exec,load=os.execute,core.load_config
local changed=false
local function commit()
 assert(not changed)
 assert(exec('uci set proxy_guard.main.enabled=0 && uci set proxy_guard.main.interval='..interval..' && uci commit proxy_guard')==0)
 changed=true
end
preflight.check=function(raw)
 assert(raw.enabled=='1' and raw.interval=='17')
 if phase~='rollback' then commit() end
 return {ok=phase=='success',error='controlled preflight result'}
end
if phase=='rollback' then
 os.execute=function(cmd)
  local rc=exec(cmd)
  if not changed and cmd=='/bin/sync' then commit() end
  return rc
 end
elseif phase=='off' then
 core.load_config=function(raw)
  local result=load(raw)
  if not changed then commit() end
  return result
 end
end
local result=setup.observe()
assert(changed)
print(json.stringify(result))
""")
   assert response.get('phase')=='conflict' and not response['ok'],response
   latest=config.read_bytes()
   assert confirmed.read_bytes()==before and latest!=before and not journal.exists()
   assert run(['uci','get','proxy_guard.main.enabled']).strip()=='0'
   assert run(['uci','get','proxy_guard.main.interval']).strip()==str(interval)
   reconcile(latest)
   good(True,'a concurrent off survives '+phase+' and is confirmed separately')
  def block_restore():
   before=confirmed.read_bytes()
   update(1,17)
   trial=config.read_bytes()
   with config.open('rb') as held:
    fcntl.flock(held,fcntl.LOCK_SH)
    busy=observe("""
require('proxy-guard.preflight').check=function()return {ok=false,error='controlled failure'}end
print(json.stringify(setup.observe()))
""")
    assert busy['phase']=='rollback_pending' and busy['apply_busy'],busy
    assert json.loads(journal.read_bytes())['candidate'].encode()==trial==config.read_bytes()
   return before
  before=block_restore()
  update(0,31)
  latest=config.read_bytes()
  conflict=observe("print(json.stringify(setup.tick(false)))")
  assert conflict['phase']=='conflict' and not journal.exists() and confirmed.read_bytes()==before
  reconcile(latest)
  good(True,'a pending rollback retries without overwriting a newer CLI commit')
  before=block_restore()
  def restored():
   response=observe("print(json.stringify(setup.tick(false)))")
   assert response['phase'] in ('rollback_pending','rolled_back'),response
   assert confirmed.read_bytes()==config.read_bytes()==before
   return response['phase']=='rolled_back'
  wait(restored,'retry after releasing the UCI file',25)
  good(not journal.exists(),'the same failed trial is restored after the UCI file is released')
  for corrupted in (b'',b'invalid-uci-syntax\n'):
   config.write_bytes(corrupted)
   response=observe("print(json.stringify(setup.observe()))")
   assert response.get('phase') in ('rollback_pending','rolled_back'),response
   if response['phase']=='rollback_pending':
    wait(restored,'recovery of invalid UCI',25)
   good(config.read_bytes()==confirmed.read_bytes()==before and not journal.exists(),
        'an invalid external configuration is recovered ('+str(len(corrupted))+' bytes)')

try:
 sid=login();other=login();good(sid!=other,'independent real rpcd sessions')
 good(not info().get('transaction'),'no pending transaction after normal installation')
 off();baseline=Path('/etc/config/proxy_guard').read_bytes()
 discovery=call('proxy_guard','setup_discover')
 result['vendor_discovery']=discovery
 if not any(row['device']=='br-lan' for row in discovery['interfaces']):
  lan=call('network.interface.lan','status')
  good(lan.get('device')=='br-lan' and not lan.get('up') and
       not lan.get('ipv4-address') and not lan.get('ipv6-address'),
       'vendor DHCP LAN without a lease is not reported as a configured network')
  for option,value in [('proto','static'),('ipaddr','10.77.0.1'),('netmask','255.255.255.0')]:
   run(['uci','set',f'network.lan.{option}={value}'])
  run(['uci','add_list','network.lan.ip6addr=fd77:88::1/64'])
  run(['uci','commit','network'])
  run(['/etc/init.d/network','reload'])
  def configured_lan():
   current=call('proxy_guard','setup_discover')
   return current if any(row['device']=='br-lan' and row['recommended'] for row in current['interfaces']) else None
  discovery=wait(configured_lan,'private LAN was not registered in netifd',60)
 other_configs={str(p):p.read_bytes()for p in Path('/etc/config').iterdir()if p.is_file()and p.name not in ('proxy_guard','luci')}
 good(discovery.get('read_only') and any(x['device']=='br-lan' and x['recommended'] for x in discovery['interfaces']),'discovery reads actual LAN interface and recommends it')
 good(Path('/etc/config/proxy_guard').read_bytes()==baseline,'discovery does not change committed protection configuration')

 firewall=Path('/etc/config/firewall');firewall_before=firewall.read_bytes()
 try:
  run(['uci','set','firewall.@zone[0].masq=1']);run(['uci','commit','firewall'])
  masq=call('proxy_guard','setup_discover')
  good(any(x['device']=='br-lan' and x['recommended'] for x in masq['interfaces']),'an existing masquerading LAN is still offered without changing NAT')
 finally:firewall.write_bytes(firewall_before)
 good(discovery['defaults']['enabled']=='0' and discovery['defaults']['exit_check']=='0' and discovery['defaults']['setup_complete']=='0','immutable factory defaults keep protection and exit check off')
 stage({'enabled':'1','mode':'monitor'})
 r=call('proxy_guard','apply',{'ubus_rpc_session':sid},False)
 good(r.get('ok') is False and 'Reload' in r.get('error','') and Path('/etc/config/proxy_guard').read_bytes()==baseline,'old page cannot enable without supporting confirmation flow')
 stage({'enabled':'1','exit_check':'1','expected_exit4':'not-an-ip'})
 r=call('proxy_guard','apply',{'ubus_rpc_session':sid,'confirm_flow':True},False)
 good(r.get('ok') is False and r.get('active_enabled') is False and not info().get('transaction'),'invalid enable fails before commit and clears only the enable draft')
 stage({'exit_check':'0','expected_exit4':''})
 tx=trial()
 confirmation_observed=time.monotonic()
 good(0<tx['remaining']<=30,'countdown starts at 30 seconds after actual runtime self-check')
 alien=info(other)['transaction']
 good(not alien['owned'] and 'token'not in alien,'foreign session cannot read confirmation secret')
 denied=call('proxy_guard','setup_confirm',{'ubus_rpc_session':other,'id':tx['id'],'token':tx['token']},False)
 good(denied.get('ok') is False,'foreign session cannot confirm even with copied token')
 r=call('proxy_guard','apply',{'ubus_rpc_session':other,'confirm_flow':True},False)
 good(r.get('ok') is False,'second enabled apply cannot replace pending transaction')
 elapsed=time.monotonic()-confirmation_observed
 if elapsed>=max(0,tx['remaining']-12):
  off()
  tx=trial()
  result['separate_confirmation_trial']={'scope':'positive confirmation and concurrent reads',
                                         'previous_elapsed_seconds':round(elapsed,3),
                                         'remaining_at_new_trial':tx['remaining']}
 overlapping=[]
 def observe_confirmation():
  for _ in range(8):
   sample=info()
   overlapping.append({'at':time.monotonic(),'transaction':
     {k:v for k,v in (sample.get('transaction') or {}).items() if k not in ('token',)},
     'result':sample.get('last_result')})
   last=sample.get('last_result') or {}
   if last.get('id')==tx['id']:return
   time.sleep(.15)
 with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
  observations=pool.submit(observe_confirmation)
  finished_at=time.monotonic()
  finish(tx)
  observations.result(timeout=40)
 result['concurrent_confirmation']={'started_at':finished_at,'observations':overlapping}
 good(bool(overlapping) and all(not (row['transaction'].get('id')==tx['id'] and
     (row['result'] or {}).get('id')==tx['id']) for row in overlapping),
      'concurrent live setup reads never report the same transaction as pending and completed')
 good(not info().get('transaction') and info()['last_result']['phase']=='confirmed','explicit confirmation accepts candidate')
 good(call('proxy_guard','status')['enforcement']=='off','monitor-only mode never installs blocking rules')
 previous=call('proxy_guard','setup_previous')
 good(previous['draft']['enabled']=='1' and previous['draft']['mode']=='monitor','restore entry loads latest confirmed configuration')
 off();baseline=Path('/etc/config/proxy_guard').read_bytes()
 tx=trial()
 with open('/var/lock/proxy-guard.lock','a') as held:
  fcntl.flock(held,fcntl.LOCK_EX)
  try:
   cancel=finish(tx,'setup_cancel')
   good(cancel.get('queued') is True and cancel.get('phase')=='rollback_pending' and cancel.get('apply_busy') is True,
        'authenticated cancellation is durably queued while the native worker lock is held')
   good(info().get('transaction',{}).get('phase')=='rollback_pending',
        'a queued cancellation stays pending until the restored runtime is verified')
  finally:fcntl.flock(held,fcntl.LOCK_UN)
 wait(lambda:not info().get('transaction'),'queued cancellation did not finish after lock release',45)
 good(Path('/etc/config/proxy_guard').read_bytes()==baseline and info()['last_result']['reason']=='user_cancelled',
      'cancel restores exact previous configuration and retains the user decision')
 good(call('proxy_guard','status')['enforcement']=='off','cancel restores effective disabled rule state')
 tx=trial();time.sleep(tx['remaining']+4)
 wait(lambda:not info().get('transaction'),'backend did not time out',15)
 good(Path('/etc/config/proxy_guard').read_bytes()==baseline,'without browser activity countdown restores exact configuration')
 good(info()['last_result']['phase']=='rolled_back' and info()['last_result']['reason']=='confirmation_timeout','timeout records rollback rather than success')
 late=call('proxy_guard','setup_confirm',{'ubus_rpc_session':sid,'id':tx['id'],'token':tx['token']},False)
 good(late.get('ok') is False,'late confirmation cannot reactivate expired settings')
 # Standard LuCI global UCI commit must enter the same confirmation mechanism.
 stage({'enabled':'1','mode':'monitor','exit_check':'0','passwall_watch':'0','boot_guard':'0','schedule_enabled':'0'})
 call('uci','commit',{'ubus_rpc_session':sid,'config':'proxy_guard'})
 unclaimed=wait(lambda:(info().get('transaction')or{}).get('claimable') and info()['transaction'],'global Apply was not observed')
 good('token'not in unclaimed,'external Apply does not expose unclaimed token')
 claimed=transaction_rpc('setup_claim',{'ubus_rpc_session':sid})['transaction']
 good(claimed['owned'] and claimed['remaining']<=120,'authenticated page claims global Apply without resetting timer')
 tx=wait(lambda:confirming(),'claimed runtime self-check failed');finish(tx)
 off();baseline=Path('/etc/config/proxy_guard').read_bytes()
 if args.round==2:
  tx=trial()
  Path('/etc/proxy-guard/setup/pending.json').write_text('{}')
  wait(lambda:not Path('/etc/proxy-guard/setup/pending.json').exists(),'invalid journal did not recover',45)
  good(Path('/etc/config/proxy_guard').read_bytes()==baseline,'valid JSON with invalid journal schema restores independent backup')
  tx=trial()
  run(['/etc/init.d/proxy-guard','stop'],timeout=90)
  wait(lambda:not info().get('transaction'),'manual stop did not cancel trial',40)
  good(Path('/etc/config/proxy_guard').read_bytes()==baseline and Path('/var/run/proxy-guard/stopped').exists(),'explicit service stop cancels pending trial without restarting it')
  run(['/etc/init.d/proxy-guard','start'],timeout=90)
  wait(lambda:call('proxy_guard','status').get('enforcement')=='off','explicit restart off state',40)
 # Two direct commits can arrive within a single confirmation window.
 # A stale trial must yield to the newer emergency off, including other edits.
 config=Path('/etc/config/proxy_guard')
 saved=config.read_bytes()
 run(['uci','set','proxy_guard.main.enabled=1'])
 run(['uci','set','proxy_guard.main.mode=monitor'])
 run(['uci','set','proxy_guard.main.interval=19'])
 run(['uci','commit','proxy_guard'])
 first=wait(lambda:confirming(),'first external transaction did not reach confirmation')
 good(first.get('claimable') and not first.get('owned') and not first.get('token'),'direct commit starts an unclaimed trial')
 run(['uci','set','proxy_guard.main.enabled=0'])
 run(['uci','set','proxy_guard.main.interval=23'])
 run(['uci','commit','proxy_guard'])
 latest=config.read_bytes()
 good(latest!=saved and run(['uci','get','proxy_guard.main.enabled']).strip()=='0','newer external commit requests emergency off with different settings')
 seen=[]
 def newer_off():
  doc=info();last=doc.get('last_result')or{}
  if last.get('phase')=='conflict' and last.get('id')==first['id'] and last.get('reason')=='configuration_changed':
   seen.append('conflict')
  return not doc.get('transaction') and last.get('reason')=='explicit_off' and last.get('ok') is True and last.get('id')!=first['id']
 wait(newer_off,'newer explicit off did not settle',40)
 good('conflict'in seen and config.read_bytes()==latest and Path('/etc/proxy-guard/setup/confirmed').read_bytes()==latest,'old trial reports conflict and never overwrites the newer external commit')
 def inactive():
  state=call('proxy_guard','status')
  return state.get('enabled') is False and state.get('enforcement')=='off' and state.get('firewall_present') is False
 wait(inactive,'newer off did not remove policy',35)
 good(run(['uci','get','proxy_guard.main.interval']).strip()=='23' and inactive(),'newer off and unrelated option are both effective')
 concurrent_commits()
 save_contention()
 good(all(Path(name).read_bytes()==data for name,data in other_configs.items()),'setup leaves network, firewall, DNS and client configuration untouched')
 result['ok']=True
except Exception:
 result['error']=traceback.format_exc();print(result['error'],flush=True)
finally:
 record()
raise SystemExit(0 if result['ok']else 1)
