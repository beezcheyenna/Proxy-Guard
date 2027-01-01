if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import time,subprocess as sp,json,hashlib
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and P('/mnt/pg-test').is_mount() and P('/mnt/pg-evidence').is_mount()
e=P('/mnt/pg-evidence');ipk=next(P('/mnt/pg-test').glob('*.ipk'))
assert hashlib.sha256(ipk.read_bytes()).hexdigest()=='33e901fd48a2daef69993ec831035b629fa4e4d3cc8aeba52b8889bf75bbccc3'
def run(*a):return sp.run(a,text=True,check=True,capture_output=True,timeout=165).stdout.strip()
def active():
 info=json.loads(run('ubus','-S','call','service','list','{"name":"proxy-guard"}'))
 return 'proxy-guard' in info,sum(bool(x['running'])for x in info.get('proxy-guard',{}).get('instances',{}).values())
def state():
 return [hashlib.sha256(P('/etc/config/'+name).read_bytes()).hexdigest() for name in ('network','dhcp','firewall')]
def ready():
 for i in range(35):
  if sp.run(['ubus','list','proxy_guard'],capture_output=True).stdout.strip()==b'proxy_guard':return
  time.sleep(1)
 raise AssertionError('no RPC registration')
def step(tag,*args):
 pre=active()
 r=sp.run(['opkg',*args],text=True,capture_output=True,timeout=200)
 for suffix,text in [('stdout',r.stdout),('stderr',r.stderr)]:(e/(tag+'.'+suffix)).write_text(text)
 removed=args[0]=='remove'
 if not removed:ready()
 else:
  for i in range(35):
   if not sp.run(['ubus','list','proxy_guard'],capture_output=True).stdout.strip():break
   time.sleep(1)
 after=active()
 rules=run('nft','list','tables')
 rec=dict(action=tag,pre=pre,post=after,rc=r.returncode,stderr_not_found='Not found' in r.stderr,stdout_not_found='Not found' in r.stdout,net=state()==baseline,policy='proxy_guard' in rules,
    files=P('/usr/libexec/proxy-guard-core').is_file(),rpc=bool(sp.run(['ubus','list','proxy_guard'],capture_output=True).stdout.strip()),startup=bool(list(P('/etc/rc.d').glob('*proxy-guard*'))))
 with (e/'removal.jsonl').open('a')as f:print(json.dumps(rec),file=f)
 print(rec,flush=True)
 assert all(rec[k]!=removed for k in ('files','rpc','startup')) and r.returncode==0 and rec['net'] and not rec['policy']
 if removed:assert after==(False,0)
 if 'running' in tag:assert pre[1]>0
for fam in ['-4','-6']:assert not run('ip',fam,'route','show','default')
baseline=state()
name='luci-app-proxy-guard'
step('install','install',ipk)
assert run('uci','get','proxy_guard.main.enabled')=='0'
step('force-disabled','--force-reinstall','install',ipk)
step('remove-disabled','remove',name)
step('reinstall','install',ipk)
for k,v in dict(enabled='1',setup_complete='1',mode='monitor',boot_guard='0',api_enabled='0').items():run('uci','set','proxy_guard.main.'+k+'='+v)
run('uci','commit','proxy_guard');run('/etc/init.d/proxy-guard','start')
for n in range(30):
 if active()[1]>0:break
 time.sleep(1)
time.sleep(3)
step('remove-running','remove',name)
for fam in ['-4','-6']:assert not run('ip',fam,'route','show','default')
