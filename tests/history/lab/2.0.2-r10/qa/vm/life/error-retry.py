if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import time,subprocess as sp,json,hashlib
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and P('/mnt/pg-test').is_mount() and P('/mnt/pg-evidence').is_mount()
e=P('/mnt/pg-evidence');ipk=next(P('/mnt/pg-test').glob('*.ipk'))
assert hashlib.sha256(ipk.read_bytes()).hexdigest()=='ac2a845f0fdd3738507b26fbe5a77ad7fbc4291e0d4080b803ec65951e78a905'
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
for fam in ('-4','-6'):assert not run('ip',fam,'route','show','default')
baseline=state()
name='luci-app-proxy-guard'
service=P('/etc/init.d/proxy-guard')
assert not service.exists()
run('opkg','install',ipk);ready()
assert run('uci','get','proxy_guard.main.enabled')=='0' and active()==(False,0)
contents=service.read_bytes()
diag='Command failed: ubus call service delete { "name": "proxy-guard" } (Not found)'
for code,msg in [(41,diag),(42,'fixture: stop failed'),(43,diag+'\nfixture: extra diagnostic')]:
 assert active()==(False,0)
 # Fault injection on the disposable guest only. Preserve non-stop invocations.
 header,rest=contents.split(b'\n',1)
 assert header.startswith(b'#!')
 backup=service.with_name('proxy-guard-diag-backup')
 backup.write_bytes(contents);backup.chmod(0o755)
 import shlex
 wrapper='#!/bin/sh\nif [ "$1" = stop ]; then\n printf "%s\\n" '+shlex.quote(msg)+' >&2\n exit '+str(code)+'\nfi\nexec '+str(backup)+' "$@"\n'
 try:
  service.write_text(wrapper)
  q=sp.run(['opkg','remove',name],text=True,capture_output=True,timeout=110)
  assert service.is_file()
 finally:
  if service.exists():service.write_bytes(contents)
  backup.unlink()
 for label,value in [('stdout',q.stdout),('stderr',q.stderr)]: (e/('error-'+str(code)+'.'+label)).write_text(value)
 ok=msg in q.stderr
 print('diagnostic',code,'opkg',q.returncode,'stderr preserved',ok)
 assert q.returncode!=0 and ok and state()==baseline
 assert not P('/var/run/proxy-guard/removing').exists()
 meta=run('opkg','status',name)
 flags=next((row for row in meta.splitlines() if row.startswith('Status:')),'missing')
 print('opkg state after refusal',flags)
 assert 'prerm script failed' in q.stderr and 'not removing package' in q.stderr
 assert 'Version: 2.0.2-10' in meta and flags.split()[-1]=='installed'
 assert service.read_bytes()==contents and P('/usr/lib/proxy-guard/worker.lua').is_file()
 print('PASS failed stop aborts removal and retains diagnostic',code)
run('opkg','remove',name)
assert not service.exists() and state()==baseline
print('PASS uninstall after repair')

