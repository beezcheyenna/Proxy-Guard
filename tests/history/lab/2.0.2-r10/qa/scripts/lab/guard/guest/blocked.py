if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json, time, subprocess as sp, shutil, sys, hashlib, os, threading
from pathlib import Path as P
import native_heartbeat_api as hb
assert P('/etc/pgvm-fixture').is_file() and P('/.proxy-guard-test-root').is_file()
E=P('/mnt/pg-evidence')
assert E.is_mount()
scenario=sys.argv[1]
mode='monitor' if 'monitor' in scenario else 'guard'
off=scenario.startswith('offlive')
forced=scenario.startswith('stopped')
def save(k,x): (E/k).write_text(json.dumps(x,indent=2)+'\n')
def info(*v):print(round(time.monotonic(),3),*v,flush=True)
def ok(x,name):
 if not x:raise AssertionError(name)
 info('PASS',name)
def run(*args):return hb.run(*args).strip()
def call(name,method,args={}):return json.loads(run('ubus','-S','call',name,method,json.dumps(args)))
def services(name):return call('service','list',{'name':name}).get(name,{}).get('instances',{})
def pids(name):return {k:x.get('pid') for k,x in services(name).items() if x.get('running')}
def cfg():
 return {f:hashlib.sha256(P('/etc/config/'+f).read_bytes()).hexdigest() for f in ['network','firewall','dhcp','proxy_guard']}
def verify(ver,tag,expect):
 st=hb.state()
 ids=pids('proxy-guard'); watch=pids('proxy-guard-setup')
 save(tag+'.json',dict(status=st,main=ids,setup=watch,configs=cfg()))
 info(tag,ids,watch,{k:st.get(k)for k in ['enabled','mode','enforcement','phase','firewall_present','stale','package_release']})
 ok(st['package_release']==ver and st['enabled']==expect,tag+' revision and enabled')
 ok(len(watch)==1 and (set(ids)=={'instance1','supervisor','heartbeat','fast_watch'} if expect else not ids),tag+' main and setup counts')
 if expect:ok(st['mode']==mode and st['enforcement']==('off' if mode=='monitor' else 'allowing'),tag+' mode and firewall')
 ok(not st['stale'] and st['firewall_present']==(expect and mode=='guard'), tag+' fresh RPC state and policy')
 info('kernel tables', 'inet proxy_guard' in run('nft','list','tables'))
 return ids,watch
def install(ver):
 target=next(P('r'+str(ver)).glob('*.ipk'))
 label='first' if ver==9 else 'upgrade'
 a=time.monotonic()
 r=sp.run(['opkg','install',str(target)],capture_output=True,text=True,timeout=120)
 b=time.monotonic()
 save(label+'.json',dict(start=a,finish=b,rc=r.returncode))
 (E/(label+'.stdout')).write_text(r.stdout);(E/(label+'.stderr')).write_text(r.stderr)
 ok('Not found' not in r.stderr+r.stdout,label+' no spurious error')
 info(label,r.returncode,r.stdout[:210],r.stderr[:350])
 ok(not r.returncode and ('Version: 2.0.2-'+str(ver)) in run('opkg','status','luci-app-proxy-guard'),label+' installed')
 ok(run('/usr/libexec/proxy-guard-core','check')=='2.0.2',label+' core')
 files=json.loads(P('r'+str(ver)+'.json').read_text())
 bad=[k for k,h in files.items() if k!='etc/config/proxy_guard' and hashlib.sha256(P('/'+k).read_bytes()).hexdigest()!=h]
 ok(not bad,label+' package files '+str(bad))
 ok(all(P('/etc/rc.d/'+n).is_symlink()for n in ['S17proxy-guard-setup','K09proxy-guard-setup','S18proxy-guard','K10proxy-guard']),label+' boot links')
 ok(not P('/var/run/proxy-guard/removing').exists() and not P('/etc/proxy-guard/setup/pending.json').exists(),label+' no incomplete transaction')
 return a,b
def fresh(ver,after):
 def match():
  s=hb.state();h=s.get('heartbeat') or {}
  return s['package_release']==ver and s.get('enabled') and s.get('mode')==mode and not s.get('stale') and h.get('last_success_uptime',0)>after and h.get('allowed') and s['enforcement']==('off' if mode=='monitor' else 'allowing') and len(pids('proxy-guard'))==4
 hb.wait(match,50)
 info('healthy',len(hb.COUNTS),hb.state()['heartbeat'].get('last_success_uptime'))
def configure():
 hb.uci({'enabled':'1','mode':mode,'setup_complete':'1','interfaces':'hb-in','sources4':'198.19.231.0/24','sources6':'2001:db8:231::/64','local4':'198.19.231.0/24','local6':'fd00::/64','proxy_ports':'19080','passwall_watch':'0','client_auto_ports':'0','proxy_client':'auto','socks_port':'19080','startup_grace':'0','exit_check':'0','check_mode':'public','public_hb_interval':'3','public_hb_timeout':'3','public_hb_fail':'1','public_hb_recover':'2','api_enabled':'0'})
 hb.confirm_change(trace=E/'setup.jsonl')
 info('confirmed',mode)
def wire():
 proc=sp.Popen(['ip','netns','exec','hblan','python3','-Bu','/tmp/heartbeat_network_fixture.py','batch'],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
 assert proc.stdout.readline().strip()=='READY'
 row=json.dumps([[f,p,'232'] for f in ['4','6'] for p in ['tcp','udp']])+'\n'
 def sample():
  t=time.monotonic();proc.stdin.write(row);proc.stdin.flush();v=json.loads(proc.stdout.readline())
  with (E/'traffic.jsonl').open('a') as log:print(json.dumps([t,time.monotonic(),v]),file=log)
  return v
 return sample,proc
def main():
 install(9)
 if P('/etc/init.d/nikki').exists():run('/etc/init.d/nikki','stop')
 shutil.copyfile('heartbeat_network_fixture.py','/tmp/heartbeat_network_fixture.py')
 run('python3','/tmp/heartbeat_network_fixture.py','setup')
 hb.start_probe_fixture()
 sample,proc=wire()
 hb.wait(lambda:all(sample()),14);info('4 traffic types ready')
 if not off:
  configure();fresh(9,0)
 prior=verify(9,'before',not off)
 hb.mode['public']='deny'
 hb.wait(lambda:hb.state().get('enforcement')=='blocked',30)
 ok(not any(sample()),'blocked before upgrade')
 if forced:
  run('/etc/init.d/proxy-guard','stop')
  hb.wait(lambda:not services('proxy-guard'),20)
  ok(run('uci','get','proxy_guard.main.enabled')=='1','enabled but main manually stopped')
 ok(not any(sample()),'four denied flows immediately before opkg')
 baseline=cfg();before_serv=services('proxy-guard');save('upgrade-start.json',dict(service=before_serv,setup=services('proxy-guard-setup'),hashes=baseline))
 stop=threading.Event()
 def rules():
  old=None
  with (E/'policy-states.jsonl').open('a') as f:
   while not stop.is_set():
    ts=time.monotonic()
    r=sp.run(['nft','list','table','inet','proxy_guard'],capture_output=True,text=True,timeout=8)
    import re
    text=re.sub(r'counter packets [0-9]+ bytes [0-9]+','counter',r.stdout)
    text=re.sub(r'expires [^ ,}]+','expires',text)
    key=hashlib.sha256(text.encode()).hexdigest()[:12] if not r.returncode else 'missing'
    if old!=key:
     (E/('rules-'+key+'.txt')).write_text(r.stdout+r.stderr)
     old=key
    print(json.dumps([ts,time.monotonic(),r.returncode,key]),file=f,flush=True)
    stop.wait(.25)
 rt=threading.Thread(target=rules,daemon=True);rt.start()
 def loop():
  while not stop.is_set():sample();stop.wait(.18)
 th=threading.Thread(target=loop,daemon=True);th.start()
 try:
  a,b=install(10)
  ok(cfg()==baseline,'configs unchanged')
  ok(not list(P('/var/run/proxy-guard').glob('stop.*')),'no leaked stop log')
  if off:
   verify(10,'disabled',False)
   configure()
  hb.wait(lambda:len(pids('proxy-guard'))==4 and hb.state().get('enforcement')=='blocked',30)
  time.sleep(4)
  save('still-blocked.json',hb.state())
  denied_samples=[json.loads(line)for line in (E/'traffic.jsonl').read_text().splitlines()][1:]
  ok(len(denied_samples)>=4 and all(not any(s[2]) for s in denied_samples),'all blocked samples before, during and after upgrade')
  save('blocked-through.json',{'uptime':time.monotonic(),'count':len(denied_samples)})
  hb.mode['public']='good'
  fresh(10,time.monotonic())
  after=verify(10,'upgraded',True)
  ok(not set(prior[0].values())&set(after[0].values()) and prior[1]!=after[1],'fresh workers and setup watcher')
  info('samples collected')
 finally:stop.set();th.join(5);rt.join(5)
 ok(all(sample()),'four flows after upgrade')
 ok(not call('proxy_guard','setup_info',{'ubus_rpc_session':'local'}).get('transaction'),'no pending trial')
 hb.mode['public']='deny'
 def denied():
  s=hb.state()
  return s.get('heartbeat',{}).get('allowed') is False and s.get('enforcement')==('off' if mode=='monitor' else 'blocked')
 hb.wait(denied,30)
 save('denied.json',hb.state())
 v=sample();info('deny',v)
 ok(v==[mode=='monitor']*4,'expected behavior on failed heartbeat')
 hb.mode['public']='good'
 fresh(10,time.monotonic())
 ok(all(sample()),'recovered all four traffic types')
 verify(10,'recovered',True)
 if not off:ok(cfg()==baseline,'final configs unchanged')
 proc.stdin.close();proc.wait(timeout=10)
 info('PASS end',scenario)
try:main()
except Exception:
 try:save('exception-state.json',hb.state())
 except Exception:pass
 raise
