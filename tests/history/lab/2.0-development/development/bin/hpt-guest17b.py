if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,os,signal,time,hashlib,subprocess
from pathlib import Path as P
from subprocess import run
out=P('/mnt/pg-evidence')
assert P('/etc/pgvm-fixture').is_file() and P('/.proxy-guard-test-root').is_file() and out.is_mount()
home=P('/etc/init.d/homeproxy')
dirs=P('/tmp/observe-hpt')
dirs.mkdir(mode=0o700)
wrapper=dirs/'ip'
wrapper.write_text('''#!/bin/sh
if [ "$*" = "tuntap del mode tun name singtun0" ]; then
  /sbin/ip "$@" 2>/tmp/observe-hpt/error
  r=$?
  printf '%s\\n' "$r" >>/tmp/observe-hpt/exit
  exit "$r"
fi
exec /sbin/ip "$@"
''')
wrapper.chmod(0o700)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def verify():
 assert digest(home)=='47e624476a7a409209496de47cd64f73fed7dc86698cf6d6ec2b286c25c88340'
 assert digest(P('/etc/rc.common'))=='dd8ae95c78d10cccf78cb487874f163ace4c1ee14dace05fe28393b19ba639e4'
 assert P('/sbin/ip').resolve()==P('/usr/libexec/ip-full')
 s=json.loads(run(['ubus','call','proxy_guard','status','{}'],check=True,capture_output=True,timeout=12).stdout)
 assert s['enabled'] is False and s['enforcement']=='off',(s.get('enabled'),s.get('enforcement'))
verify()
def related(p):
 try:return p.joinpath('comm').read_text().strip()=='sing-box' and b'/homeproxy/sing-box-c.json' in (p/'cmdline').read_bytes()
 except OSError:return False
def proc():return [p for p in P('/proc').glob('[0-9]*') if related(p)]
def ready(up):
 end=time.monotonic()+40
 while time.monotonic()<end:
  ps=proc()
  if len(ps)==int(up) and P('/sys/class/net/singtun0').exists()==up:return ps[0] if up else None
  time.sleep(.1)
 raise RuntimeError(('homeproxy readiness',up,len(proc()),P('/sys/class/net/singtun0').exists()))
def paused(p):
 return next(k for k in (p/'status').read_text().splitlines()if k.startswith('State:')).split()[1]=='T'
env=dict(os.environ,PATH=str(dirs)+':'+os.environ['PATH'],LC_ALL='C')
for i,hold in enumerate([False,False,True,False,True,False]):
 p=ready(True)
 time.sleep(1.5)
 assert related(p)
 for f in ['error','exit']:(dirs/f).unlink(missing_ok=True)
 try:
  if hold:
   os.kill(int(p.name),signal.SIGSTOP)
   for _ in range(100):
    if paused(p):break
    time.sleep(.02)
   assert paused(p)
  t=time.monotonic()
  result=run([str(home),'stop'],env=env,capture_output=True,timeout=75)
  duration=time.monotonic()-t
  held_through_exit=related(p) and paused(p)
 finally:
  if hold and related(p):os.kill(int(p.name),signal.SIGCONT)
 proof=(dirs/'exit').read_text().splitlines()
 assert len(proof)==1 and int(proof[0])==result.returncode
 err=(dirs/'error').read_text().strip()
 category=('busy' if 'busy' in err.lower() else 'other')if err else 'none'
 snap=dict(index=i,requested_pause=hold,held_at_return=held_through_exit,stop_exit=result.returncode,tun_exit=int(proof[0]),reason=category,still_attached=P('/sys/class/net/singtun0').exists(),process_exists=bool(proc()))
 with (out/'returned.jsonl').open('a')as f:f.write(json.dumps(snap)+'\n')
 if err:(out/('tun-'+str(i)+'.log')).write_text(err+'\n')
 print('BEFORE CLEANUP',snap,flush=True)
 end=time.monotonic()+15
 while time.monotonic()<end and (proc() or P('/sys/class/net/singtun0').exists()):time.sleep(.1)
 assert not proc()
 extra=False
 if P('/sys/class/net/singtun0').exists():
  assert result.returncode!=0
  extra=True
  retire=run(['/sbin/ip','tuntap','del','mode','tun','name','singtun0'],capture_output=True,timeout=10)
  print('after release cleanup',retire.returncode,flush=True)
  assert retire.returncode==0
 ready(False);verify()
 start=run([str(home),'start'],capture_output=True,timeout=90)
 assert start.returncode==0
 new=ready(True)
 assert new!=p
 verify()
 item=dict(index=i,requested_pause=hold,held_at_return=held_through_exit,proxy_guard='disabled',stop_exit=result.returncode,tun_exit=int(proof[0]),reason=category,stderr_sha256=digest(dirs/'error'),seconds=round(duration,3),restarted=True,cleanup_after_release=extra)
 with (out/'control.jsonl').open('a')as f:f.write(json.dumps(item)+'\n')
 print(item,flush=True)
 if err:(out/('tun-'+str(i)+'.log')).write_text(err+'\n')
print('complete',flush=True)
