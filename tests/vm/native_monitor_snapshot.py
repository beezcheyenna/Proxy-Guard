#!/usr/bin/env python3
"""Native worker boundary regression; only in a disconnected disposable router.
Lock the worker jobs, replay boundary snapshots, and let real HTTPS probes
and the installed Lua/UCI/nft code run. Compare an archived old worker with the
candidate worker without replacing installed program files. Keep the matching
archived core.lua next to the old worker, or pass its path as argument 3.
"""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from pathlib import Path
import sys,json,time,subprocess,fcntl,traceback,hashlib
assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
old_path,new_path=map(Path,sys.argv[1:3])
old_core=Path(sys.argv[3]) if len(sys.argv)>3 else old_path.with_name('core.lua')
assert old_core.is_file(), 'Supply the matching archived core.lua'
D=Path('/tmp/pg-monitor-snapshot-regression');D.mkdir()
R=Path('/var/run/proxy-guard');checks=[];locks=[];original=None;sid=None
result={'ok':False,'checks':checks,'workers':{str(p):hashlib.sha256(p.read_bytes()).hexdigest()for p in [old_path,old_core,new_path]}}
def cmd(args,timeout=45,check=True,**kw):
 p=subprocess.run(args,capture_output=True,text=True,timeout=timeout,**kw)
 if check:assert p.returncode==0,(args[:3],p.returncode,p.stderr[-800:],p.stdout[-800:])
 return p.stdout
def rpc(o,m,d=None):
 v=json.loads(cmd(['ubus','-t','20','call',o,m,json.dumps(d or{})],25)or'{}')
 assert v.get('ok',True)is not False,(m,v);return v
def status():return rpc('proxy_guard','status')
def wait(fn,label,timeout=120):
 end=time.monotonic()+timeout
 while time.monotonic()<end:
  v=fn()
  if v:return v
  time.sleep(.2)
 raise AssertionError(label)
def apply(v):
 rpc('uci','set',{'ubus_rpc_session':sid,'config':'proxy_guard','section':'main','values':v})
 a=rpc('proxy_guard','apply',{'ubus_rpc_session':sid,'confirm_flow':True})
 if a.get('confirmation_required'):
  t=a['transaction'];wait(lambda:(rpc('proxy_guard','setup_info',{'ubus_rpc_session':sid}).get('transaction')or{}).get('phase')=='confirming','configuration self-check')
  rpc('proxy_guard','setup_confirm',{'ubus_rpc_session':sid,'id':t['id'],'token':t['token']})
def good(v,label):
 assert v,label;checks.append(label);print('PASS '+label,flush=True)
def thaw():
 for f in locks:
  try:fcntl.flock(f,fcntl.LOCK_UN);f.close()
  except OSError:pass
 locks.clear()
def freeze():
 # The native session intentionally rejects stopped role processes. Hold
 # their regular job locks instead, keeping all procd identities live.
 for attempt in range(120):
  try:
   for name in ['proxy-guard.lock','proxy-guard-fast.lock','proxy-guard-supervision.lock','proxy-guard-heartbeat.lock']:
    f=open('/var/lock/'+name,'a')
    try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BaseException: f.close();raise
    locks.append(f)
   return
  except BlockingIOError:thaw();time.sleep(.2)
 raise AssertionError('could not isolate native jobs between transactions')
def atomic(path,obj):
 temp=path.with_name(path.name+'.boundary');temp.write_text(json.dumps(obj));temp.replace(path)
def descendants(root):
 rows={}
 for p in Path('/proc').glob('[0-9]*'):
  try:rows[int(p.name)]=(int(p.joinpath('stat').read_text().split(') ',1)[1].split()[1]),p.joinpath('cmdline').read_bytes())
  except (OSError,ValueError,IndexError):pass
 owned={root};changed=True
 while changed:
  changed=False
  for pid,(parent,args)in rows.items():
   if parent in owned and pid not in owned:owned.add(pid);changed=True
 return [(p,rows[p][1])for p in owned if p in rows]
def scenario(name,path,phase):
 up=int(float(Path('/proc/uptime').read_text().split()[0]))
 fast=dict(baseline_fast);fast.update(phase=phase,holding=True,boot_pending=False,log_pending=False,probe_after=up-2,probe_floor=0,delay_until=up-1,updated_uptime=up,trip=baseline_fast.get('trip',0)+1,stale=False)
 state=dict(baseline_status);state.update(phase='blocked',blocked=True,successes=0,failures=0,next_probe=0,last_probe=0,last_probe_at=0,last_probe_ok=False,primary_probe_ok=False,fast_trip=fast['trip'],fast_generation=fast.get('generation'))
 cmd(['nft','flush','set','inet','proxy_guard','healthy_ifaces'])
 atomic(R/'status.json',state)
 if phase=='missing':(R/'fast.json').unlink(missing_ok=True)
 else:
  if phase=='stale':fast['updated_uptime']=up-10
  atomic(R/'fast.json',fast)
 started=time.monotonic()
 marker=D/(name+'.native')
 lua="""
package.path='/usr/lib/?.lua;'..package.path
if arg[2]~='' then
    package.path=arg[2]:match('^(.+/)')..'../?.lua;'..package.path
    package.loaded['proxy-guard.core']=assert(loadfile(arg[2]))()
else
    local native=require 'proxy_guard_native'
    local batch=native.https_batch
    native.https_batch=function(urls,options)
        local file=assert(io.open(arg[3],'a'))
        for _ in ipairs(urls) do assert(file:write('1')) end
        assert(file:close())
        return batch(urls,options)
    end
end
local w=assert(loadfile(arg[1]))()
local ok=w.tick(arg[4]=='seed')
if not ok then
    local state=assert(io.open('/var/run/proxy-guard/status.json'))
    local saved=require('luci.jsonc').parse(state:read('*a'));state:close()
    error(saved and saved.reason or 'worker rejected fixture')
end
"""
 script=D/'tick.lua';script.write_text(lua)
 out=(D/(name+'.log')).open('w')
 p=subprocess.Popen(['lua',str(script),str(path),str(old_core) if path==old_path else '',str(marker)],stdout=out,stderr=subprocess.STDOUT,pass_fds=tuple(f.fileno()for f in locks))
 seen=set();samples=[]
 while p.poll()is None:
  for pid,args in descendants(p.pid):
   if b'curl' in args.split(bytes([0]))[0] and b'www.gstatic.com' in args:seen.add(pid)
  if (seen or marker.exists()) and phase not in ['missing','stale']:fast['phase']='sensitive'
  fast['updated_uptime']=int(float(Path('/proc/uptime').read_text().split()[0]))
  if phase=='stale':fast['updated_uptime']-=10
  if phase!='missing':atomic(R/'fast.json',fast)
  if time.monotonic()-started>45:p.kill();raise AssertionError(name+' tick timeout')
  time.sleep(.03)
 out.close();assert p.returncode==0,(name,(D/(name+'.log')).read_text())
 s=json.loads((R/'status.json').read_text())
 value={'curl_processes':len(seen),'native_requests':marker.stat().st_size if marker.exists() else 0,'seconds':time.monotonic()-started,'state':s,'final_fast':fast}
 (D/(name+'.json')).write_text(json.dumps(value,indent=2))
 return value
delay_marker=Path('/tmp/pg-offline-fixture/observe-boundary')
try:
 delay_marker.touch()
 sid=rpc('session','login',{'username':'root','password':''})['ubus_rpc_session']
 original={k:v for k,v in rpc('uci','get',{'config':'proxy_guard','section':'main'})['values'].items()if not k.startswith('.')}
 (D/'original-config.json').write_text(json.dumps(original))
 apply({'enabled':'1','mode':'guard','passwall_watch':'1','passwall_log_watch':'0','boot_guard':'0','self_heal':'0','check_mode':'web','exit_provider':'text','udp_check':'0','exit_check':'1','expected_exit4':'9.9.9.9','exit_url':'https://api.ipify.org/','exit_fallback_url':'https://4.ident.me/','interval':'5','timeout':'3','min_success':'1','fail_threshold':'1','recover_threshold':'1','startup_grace':'0','schedule_enabled':'0','fast_wait_enabled':'1','fast_wait_seconds':'15','fast_stable_enabled':'1','fast_stable_seconds':'60','targets':['https://www.gstatic.com/generate_204|204','https://connectivity-check.ubuntu.com/|204']})
 wait(lambda:status().get('enforcement')=='allowing','healthy baseline before boundary replay',160)
 # This is an intentionally mismatched HTTP target, served by the private TLS fixture.
 apply({'targets':['https://www.gstatic.com/generate_204|200','https://connectivity-check.ubuntu.com/|204']})
 wait(lambda:(R/'fast.json').exists()and json.loads((R/'fast.json').read_text()).get('stamp')==json.loads((R/'status.json').read_text()).get('config_stamp'),'matching native fast/config generation')
 wait(lambda:json.loads((R/'status.json').read_text()).get('probe_waiting') not in ('path','apply','policy','log_wait','fast_missing'),'new settings observed by a live worker',90)
 freeze()
 baseline_fast=json.loads((R/'fast.json').read_text());baseline_status=json.loads((R/'status.json').read_text())
 # Keep the valid control first. Removing fast.json invalidates the
 # separate PassWall route decision. The job locks held for this replay
 # intentionally prevent the supervisor from rebuilding that decision.
 sensitive=scenario('fixed-sensitive',new_path,'sensitive')
 good(sensitive['curl_processes']==0 and sensitive['native_requests']==1 and sensitive['state'].get('last_probe_ok')is False and len(sensitive['state'].get('probes',[]))==1,'candidate requires all targets once watcher enters sensitive phase')
 x=sensitive['state'].get('exit_check',{})
 good(x.get('attempted')is False and 'ok'not in x and 'curl_code'not in x,'skipped exit lookup has no false failure result')
 good(sensitive['state'].get('blocked')is True,'failed strict recovery leaves protection blocked')
 for mode in ['stale','missing']:
  fixed=scenario('fixed-'+mode,new_path,mode)
  # A missing snapshot also withholds the proof for the PassWall lock.
  # A stale observation still has that proof and must reach fast_missing.
  waiting=fixed['state'].get('probe_waiting')
  good(waiting=='fast_missing' or (mode=='missing' and waiting=='path'),
       'worker waits on an applicable monitor or path gate for '+mode+' input: '+str(waiting))
  good(fixed['curl_processes']==0 and fixed['native_requests']==0 and fixed['state'].get('last_probe')==0,'candidate waits for the '+mode+' monitor snapshot to become fresh')
 # The earlier release uses its own versioned firewall signature. Give
 # it a separate forced setup after all checks of the installed client.
 cmd(['lua',str(D/'tick.lua'),str(old_path),str(old_core),str(D/'seed-marker'),'seed'],75,
          pass_fds=tuple(f.fileno()for f in locks))
 baseline_status=json.loads((R/'status.json').read_text())
 assert baseline_status.get('config_stamp')
 baseline_fast['stamp']=baseline_status['config_stamp']
 for mode in ['missing','stale']:
  old=scenario('old-'+mode,old_path,mode)
  good(old['curl_processes']>0 and old['state'].get('last_probe_ok')is True and old['state']['probes'][0].get('ok')is False,'archived worker qualifies a partial success without a fresh '+mode+' monitor snapshot')
 result['ok']=True
except Exception:result['error']=traceback.format_exc();print(result['error'],flush=True)
finally:
 thaw()
 delay_marker.unlink(missing_ok=True)
 try:
  if original is not None and sid:apply(original)
 except Exception:result['cleanup_error']=traceback.format_exc();result['ok']=False
 result['finished_at']=time.time();(D/'complete.json').write_text(json.dumps(result,indent=2))
raise SystemExit(0 if result['ok'] else 1)
