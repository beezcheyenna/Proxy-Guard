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
print('armed')
