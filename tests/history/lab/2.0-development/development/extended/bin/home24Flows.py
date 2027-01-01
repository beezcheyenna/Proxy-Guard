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
rc=P('/etc/rc.common')
ip=P('/sbin/ip')
assert ip.resolve().is_file()
identity={'home':digest(home),'rc':digest(rc),'ip':str(ip.resolve()),'ip_sha256':digest(ip),'ip_exec':str(P(__import__('shutil').which('ip')).resolve())}
assert identity['ip_exec']==identity['ip']
print('configuration',identity,flush=True)
(out/'files.json').write_text(json.dumps(identity)+'\n')
(out/'rc.common').write_bytes(rc.read_bytes())
(out/'homeproxy').write_bytes(home.read_bytes())
def verify():
 assert digest(home)=='47e624476a7a409209496de47cd64f73fed7dc86698cf6d6ec2b286c25c88340'
 assert digest(rc)==identity['rc'] and digest(ip)==identity['ip_sha256']
 s=json.loads(run(['ubus','call','proxy_guard','status','{}'],check=True,capture_output=True,timeout=12).stdout)
 assert s['enabled'] is False and s['enforcement']=='off',(s.get('enabled'),s.get('enforcement'))
verify()
run(['/etc/init.d/proxy-guard','stop'],check=True,timeout=45,capture_output=True)
import ast,select
fixture=P('/mnt/pg-test/tests/native_client_guard.py')
tree=ast.parse(fixture.read_text())
child,=[ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='child_code']
(out/'traffic.json').write_text(json.dumps(dict(sha256=digest(fixture),traffic_sha256=hashlib.sha256(child.encode()).hexdigest())))
def verify():
 assert digest(home)==identity['home'] and digest(rc)==identity['rc'] and digest(ip)==identity['ip_sha256']
 code='local n=require "proxy_guard_native";assert(not n.session(true));assert(not n.session(false));assert(n.resources().process_count==0)'
 run(['lua','-e',code],check=True,capture_output=True,timeout=15)
 assert run(['/etc/init.d/proxy-guard','running'],timeout=10,capture_output=True).returncode!=0
def verify_idle():
 end=time.monotonic()+30
 while time.monotonic()<end:
  try:verify();return
  except (AssertionError,subprocess.CalledProcessError):time.sleep(.4)
 verify()
verify_idle()
def begin():
 p=subprocess.Popen(['/sbin/ip','netns','exec','pglan','python3','-u','-c',child],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 return p
def echo(ps):
 for p in ps:p.stdin.write('check\n');p.stdin.flush()
 for p in ps:
  assert select.select([p.stdout],[],[],12)[0]
  r=json.loads(p.stdout.readline())
  assert set(r)=={'tcp4','udp4','tcp6','udp6'}and all(r.values()),r
def finish(ps):
 for p in ps:p.stdin.close()
 for p in ps:assert p.wait(timeout=20)==0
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
env=dict(os.environ,PATH=str(dirs)+':'+os.environ['PATH'],LC_ALL='C')
for i in range(24):
 tracked=True
 p=ready(True)
 time.sleep(1.5)
 assert related(p)
 verify()
 for f in ['error','exit']:(dirs/f).unlink(missing_ok=True)
 width=(1,4,8)[i%3]
 ps=[]
 try:
  for _ in range(width):ps.append(begin())
  echo(ps)
  verify()
  echo(ps)
  t=time.monotonic()
  result=run([str(home),'stop'],env=env,capture_output=True,timeout=75)
  duration=time.monotonic()-t
  seen=bool(proc())
  attached=P('/sys/class/net/singtun0').exists()
 finally:finish(ps)
 proof=(dirs/'exit').read_text().splitlines() if (dirs/'exit').exists() else []
 assert len(proof)==int(tracked)
 if tracked:assert int(proof[0])==result.returncode
 err=(dirs/'error').read_text().strip() if tracked else ''
 category=('busy' if 'busy' in err.lower() else 'other') if err else ('none' if tracked else 'unobserved')
 snap=dict(index=i,observed=tracked,proxy_guard='stopped',open_connections=width*4,echoes=width*8,stop_exit=result.returncode,tun_exit=int(proof[0]) if tracked else None,reason=category,tun_at_return=attached,process_at_return=seen,seconds=round(duration,4),stderr_sha256=hashlib.sha256(result.stderr).hexdigest())
 with (out/'returned.jsonl').open('a')as f:f.write(json.dumps(snap)+'\n')
 if err:(out/('tun-'+str(i)+'.log')).write_text(err+'\n')
 print('stop',i,result.returncode,category,flush=True)
 end=time.monotonic()+15
 while time.monotonic()<end and (proc() or P('/sys/class/net/singtun0').exists()):time.sleep(.1)
 assert not proc()
 extra=P('/sys/class/net/singtun0').exists()
 if extra:
  assert result.returncode!=0
  retire=run(['/sbin/ip','tuntap','del','mode','tun','name','singtun0'],capture_output=True,timeout=10)
  assert retire.returncode==0
 ready(False);verify()
 start=run([str(home),'start'],capture_output=True,timeout=90)
 assert start.returncode==0
 new=ready(True)
 assert new!=p
 verify()
 snap.update(restarted=True,cleanup_after_stop=extra,rechecked_down=True)
 with (out/'control.jsonl').open('a')as f:f.write(json.dumps(snap)+'\n')
print('complete',flush=True)
