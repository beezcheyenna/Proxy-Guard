if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,time,sys,json,signal
from pathlib import Path as P
p=P('/mnt/pg-evidence')
assert p.is_mount()and (P('/.proxy-guard-test-root')).is_file()and P('/etc/pgvm-fixture').is_file()
cutoff=time.monotonic()+720
with (p/'independent-clock.jsonl').open('x')as f:
 while time.monotonic()<cutoff:
  t=time.monotonic();u=time.time()
  c=[int(x)for x in P('/proc/stat').read_text().splitlines()[0].split()[1:]]
  f.write(json.dumps([round(u,4),round(t,4),round(time.process_time(),5),round(time.monotonic()-t,5),c])+'\n')
  f.flush()
  time.sleep(.115)
