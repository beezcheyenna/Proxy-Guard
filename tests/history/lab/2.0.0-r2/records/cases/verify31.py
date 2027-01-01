if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import time,sys,subprocess,json,os,shutil,hashlib
from native_heartbeat_api import state,run,wait,uci,confirm_change
from native_log_gap import data
out=Path('/mnt/pg-evidence')
assert out.is_mount() and Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
mode,combo=sys.argv[1:];apk=bool(shutil.which('apk'))
def record(test,ok,extra=''):
 print('PASS' if ok else 'FAIL',test,extra,flush=True)
 assert ok,test
def obs():
 s=state()
 with (out/'status31.jsonl').open('a')as f:f.write(json.dumps(s,ensure_ascii=False)+'\n')
 return s
def until(label,pred,sec=80):
 end=time.monotonic()+sec
 last=None
 while time.monotonic()<end:
  try:s=obs()
  except Exception:time.sleep(.6);continue
  val=[s.get(k)for k in ['phase','enforcement','block_reasons','reason','passwall_path_error']]+[(s.get('heartbeat')or{}).get('phase'),(s.get('exit_check')or{}).get('outcome')]
  if last!=val:print(int(time.monotonic()),val,flush=True);last=val
  if pred(s):
   record(label,True);return s
  time.sleep(.65)
 raise AssertionError((label,last))
def setvals(name,table='passwall'):
 rows=json.loads(run('nft','-j','list','set','inet',table,name))['nftables']
 return next(r['set'] for r in rows if 'set'in r).get('elem',[])
def lists():
 val=setvals('psw_black_static')
 counts={t:sum(isinstance(x,str) if t=='address' else isinstance(x,dict) and t in x for x in val) for t in ['address','range','prefix']}
 print('blacklist',counts,val,flush=True)
 return val,counts
def package_version():
 if apk:return run('apk','--no-network','list','--installed','luci-app-proxy-guard')+run('apk','--no-network','list','--installed','luci-app-passwall')
 return run('opkg','status','luci-app-proxy-guard')+run('opkg','status','luci-app-passwall')
old=mode in ('upgrade','baseline')
version=package_version()
print('Versions', [l for l in version.splitlines() if l.startswith(('Package','Version','luci-app'))],flush=True)
record('verified PassWall version and guard revision','26.12.13-r1' in version and ('2.0.0-'+('r' if apk else '')+('1' if old else '2')) in version)
wait(lambda:Path('/tmp/etc/passwall/PSW_RULE.nft').is_file(),75)
time.sleep(1.5)
values,counts=lists()
record('matching mix of static elements',counts=={'address':9,'range':1,'prefix':5})
print('proxy method',run('uci','get','passwall.@global_forwarding[0].tcp_proxy_way').strip())
opts={'enabled':'1','mode':'guard','check_mode':'public','exit_provider':'public','proxy_client':'auto','client_auto_ports':'1','passwall_watch':'1','passwall_log_watch':'1','boot_guard':'1','self_heal':'1','fast_wait_enabled':'1','fast_wait_seconds':'10','fast_stable_enabled':'1','fast_stable_seconds':'60','cf_event_check':'0','udp_check':'0','exit_check':'1','expected_exit4':'9.9.9.9','interval':'5','timeout':'5','fail_threshold':'1','recover_threshold':'2','startup_grace':'0','schedule_enabled':'1','schedule_start':'05:59:58','schedule_end':'06:00:50','schedule_utc_offset':'+08:00','schedule_repeat':'daily','socks_port':'1070','ipv6_protect':'1'}
for k,v in {'interfaces':'br-lan','sources4':'10.77.0.0/24','sources6':'fd77:88::/64','local4':'10.77.0.0/24','local6':'fd77:88::/64'}.items():
 run('uci','-q','delete','proxy_guard.main.'+k,check=False)
 run('uci','add_list','proxy_guard.main.'+k+'='+v)
uci(opts)
confirm_change(95)
print('applied',flush=True)
warn='left-hand side expression is not an array or object'
def hb(s):return s.get('heartbeat',{}).get('phase')=='healthy' and s.get('exit_check',{}).get('outcome')=='match'
def allow(s):return s.get('enforcement')=='allowing' and not s.get('block_reasons') and not s.get('passwall_path_pending') and hb(s)
if old:
 before=until('r1 blocked despite HTTPS and exit match',lambda s:hb(s) and s.get('enforcement')=='blocked' and warn in str(s.get('passwall_path_error')))
 record('r1 wrong schedule reason during path failure','schedule_confirmation' in before['block_reasons'] and not before['schedule']['active'])
 data(False,'r1_broken')
 if mode=='baseline':sys.exit(0)
 saved=run('uci','export','proxy_guard')
 if apk:cmd=['apk','--no-network','--repositories-file','/dev/null','add',str(next(Path('/mnt/pg-test').glob('*.apk')))]
 else:cmd=['opkg','install',str(next(Path('/mnt/pg-test').glob('*.ipk')))]
 r=subprocess.run(cmd,timeout=190)
 record('upgrade exit',r.returncode==0)
 record('same UCI configuration',saved==run('uci','export','proxy_guard'))
 record('r2 version active',('2.0.0-r2' if apk else '2.0.0-2') in package_version())

manifest=json.loads(Path('/mnt/pg-test/runtime-manifest.json').read_text())['files']
record('installed revision 2 payload matches all staged hashes',all(hashlib.sha256(Path(k).read_bytes()).hexdigest()==h for k,h in manifest.items()),len(manifest))
logs0=run('logread').count(warn)
def wire(allowed,phase):
 result=data(allowed,phase,verify=False)
 assert len(result)==4
 record(phase+' IPv4/IPv6 TCP+UDP',all(v==allowed for v in result) if combo not in ('pwxr','pwx') or not allowed else result[0] and result[2] and result[3],result)
after=until('r2 healthy public HTTPS, exit, forwarding',allow,110)
record('schedule active only at configured hours',not after['schedule']['active'] and after['schedule']['timezone']=='UTC+08:00' and after['schedule']['start']=='05:59:58' and after['schedule']['finish']=='06:00:50')
def mirrors():
 p=json.loads(Path('/var/run/proxy-guard/pw-decision.json').read_text())
 assert not p.get('closed') and p['sets'].get('psw_black_static'),list(p.get('sets',{}))
 names=[i['name'] for i in p['sets']['psw_black_static'] if not i['grants']]
 record('static proxy list has a non-granting mirror',len(names)>0,names)
 return names
def compare():
 names=mirrors()
 for n in names:
  a=setvals(n,'proxy_guard_path');b=setvals('psw_black_static')
  record('all static elements identical for '+n,a==b,len(b))
compare()
wire(True,'r2_healthy')
if mode=='fixed':
 key='198.51.100.59'
 run('nft','add','element','inet','passwall','psw_black_static','{',key,'}')
 def changed():
  try:
   p=json.loads(Path('/var/run/proxy-guard/pw-decision.json').read_text())
   return any(key in setvals(i['name'],'proxy_guard_path') for i in p['sets']['psw_black_static'] if not i['grants'])
  except Exception:return False
 wait(changed,65)
 until('additional single IP handled while running',allow,65)
 compare()
 run('nft','delete','element','inet','passwall','psw_black_static','{',key,'}')
 wait(lambda:not changed(),25)
 until('removing the IP revalidated',allow,65)
 compare()
if mode in ('fixed','upgrade'):
 saved=Path('/tmp/etc/passwall/PSW_RULE.nft')
 temp=saved.with_suffix('.pending31')
 assert not temp.exists()
 saved.rename(temp)
 try:
  block=until('incomplete snapshot blocks without schedule warning',lambda s:s.get('enforcement')=='blocked' and s.get('passwall_path_pending') and s.get('probe_waiting')=='path' and 'passwall_path' in s['block_reasons'] and 'schedule_confirmation' not in s['block_reasons'] and s.get('reason')=='等待防火墙规则核验',45)
  wire(False,'r2_missing_rules')
 finally:temp.rename(saved)
 until('automatic recovery after valid snapshot restored',allow,90)
 compare()
 wire(True,'r2_recovered')
if mode=='window':
 clock=lambda sec:time.strftime('%H:%M:%S',time.gmtime(sec+28800))
 start=int(time.time())+50;finish=start+52
 uci({'schedule_start':clock(start),'schedule_end':clock(finish)})
 confirm_change(50)
 until('allowed before real window',allow,48)
 until('scheduled block truly active',lambda s:s['schedule']['active'] and s['enforcement']=='blocked' and 'schedule' in s['block_reasons'] and not s.get('passwall_path_pending'),65)
 wire(False,'r2_scheduled')
 until('recovery after scheduled window',lambda s:time.time()>=finish and not s['schedule']['active'] and allow(s),120)
 wire(True,'r2_after_window')
until('normal operation with valid permit',lambda s:allow(s) and s.get('fast_watch',{}).get('phase')=='normal',140)
record('no new scalar exception after upgrade',run('logread').count(warn)<=logs0)
compare()
record('source list still intact',values==setvals('psw_black_static'))
print('MIXED-PASS',mode,combo,flush=True)

