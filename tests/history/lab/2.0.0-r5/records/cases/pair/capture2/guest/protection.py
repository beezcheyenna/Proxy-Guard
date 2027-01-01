"""Late controlled failure and recovery phases for an isolated lab guest."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import sys,time,os
from wire import O,D,clock,write,group
assert Path('/etc/pgvm-fixture').exists() and Path('/.proxy-guard-test-root').exists() and O.is_mount()
def stream():
 n=0;limit=clock()+1420
 while not (D/'protection-done').exists() and clock()<limit:
  n+=1;t=clock()
  write('fault-sent',n=n,probes=group('fault'+str(n)),start=t)
  time.sleep(max(.04,.91-clock()+t))
if __name__=='__main__':
 assert sys.argv[1:]==['isolated-lan'] and os.path.exists('/sys/class/net/lqa1')
 stream()
