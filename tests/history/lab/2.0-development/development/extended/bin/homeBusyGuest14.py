if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,json,shutil
e=P('/mnt/pg-evidence')
assert e.is_mount() and P('/.proxy-guard-test-root').is_file() and P('/etc/pgvm-fixture').is_file()
h=P('/etc/init.d/homeproxy')
ip=P('/sbin/ip')
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
assert sha(h)=='47e624476a7a409209496de47cd64f73fed7dc86698cf6d6ec2b286c25c88340'
assert ip.resolve()==P(shutil.which('ip')).resolve() and ip.resolve().is_file()
w=P('/tmp/pg-homeproxy-compare');w.mkdir(mode=0o700)
q=w/'ip'
q.write_text(r'''#!/bin/sh
case "$*" in
 'tuntap del mode tun name singtun0')
  out=/mnt/pg-evidence/ip-stop-$$.err
  /sbin/ip "$@" 2>"$out"
  result=$?
  if [ -e /sys/class/net/singtun0 ]; then exists=1;else exists=0; fi
  read up unused </proc/uptime
  printf '%s %s %s %s %s\n' "$$" "$up" "${PG_TEST_CHECK_MODE:-unknown}" "$result" "$exists" >>/mnt/pg-evidence/stop-observed.tsv
  cat "$out" >&2
  exit "$result"
 ;;
esac
exec /sbin/ip "$@"
''')
q.chmod(0o700)
(e/'observed-identity.json').write_text(json.dumps(dict(client=sha(h),ip=sha(ip),pair=sha(P('native_client_pair.py')),guard=sha(P('native_client_guard.py')),wrapper=sha(q))))

src=P('native_client_guard.py').read_text()
needle=" run('/etc/init.d/'+client,'stop',timeout=240)"
assert src.count(needle)==1
observed=""" import signal
 assert case=='hpt' and client=='homeproxy'
 root=Path('/mnt/pg-evidence')
 def related(p):
  try:return (p/'comm').read_text().strip()=='sing-box' and b'/homeproxy/sing-box-c.json' in (p/'cmdline').read_bytes()
  except OSError:return False
 def state(p):
  return next(line for line in (p/'status').read_text().splitlines() if line.startswith('State:')).split()[1]
 tun=Path('/sys/class/net/singtun0')
 assert tun.exists() and root.is_mount()
 worker,=[p for p in Path('/proc').glob('[0-9]*')if related(p)]
 arm=time.monotonic()
 try:
  os.kill(int(worker.name),signal.SIGSTOP)
  for _ in range(100):
   if state(worker)=='T':break
   time.sleep(.02)
  assert state(worker)=='T' and related(worker)
  env=dict(os.environ,PATH='/tmp/pg-homeproxy-compare:'+os.environ['PATH'],LC_ALL='C')
  rr=subprocess.run(['/etc/init.d/homeproxy','stop'],env=env,capture_output=True,timeout=90)
  t0=time.monotonic()
  during=related(worker) and state(worker)=='T'
  tnow=tun.exists()
 finally:
  if related(worker):os.kill(int(worker.name),signal.SIGCONT)
 line,=(root/'stop-observed.tsv').read_text().splitlines()
 p,at,how,code,present=line.split()
 msg=(root/('ip-stop-'+p+'.err')).read_text().strip()
 rec=dict(initially_paused=True,held_during_exit=during,tun_present_on_exit=tnow,command_status=rr.returncode,tun_status=int(code),busy=(msg=='ioctl(TUNSETIFF): Resource busy'),mode=how,stop_elapsed=round(t0-arm,4))
 (root/'exit-observed.json').write_text(json.dumps(rec))
 assert during and tnow and rr.returncode==int(code)==1 and present=='1' and rec['busy'] and how==check_mode,rec
 print('EXPECTED CLIENT STOP BUSY',rec,flush=True)"""
later=" fresh(False,'native client stop blocks new TCP/UDP IPv4/IPv6 flows')"
assert src.count(later)==1
more=""" rec.update(block_observed_elapsed=round(time.monotonic()-t0,4),enforcement=s['enforcement'],stale_tun_while_blocked=tun.exists())
 (root/'blocked-observed.json').write_text(json.dumps(rec))
 end_busy=time.monotonic()+15
 while time.monotonic()<end_busy and related(worker):time.sleep(.05)
 assert rec['stale_tun_while_blocked'] and not related(worker)"""
done=" s=wait(lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='normal','native client restart completes stable observation',100)"
assert src.count(done)==1
verify=""" assert tun.exists() and len([p for p in Path('/proc').glob('[0-9]*')if related(p)])==1
 rec.update(new_client_active=True,final_state=s['enforcement'],stable_after_restart=s['fast_watch']['phase'])
 (root/'recovery-observed.json').write_text(json.dumps(rec))"""
copy=src.replace(needle,observed).replace(later,more+'\n'+later).replace(done,done+'\n'+verify)
assert copy.replace(observed,needle).replace(more+'\n'+later,later).replace(done+'\n'+verify,done)==src
compile(copy,'/tmp/pg-home-guard.py','exec')
P('/tmp/pg-home-guard.py').write_text(copy)
print('armed controlled stop')
