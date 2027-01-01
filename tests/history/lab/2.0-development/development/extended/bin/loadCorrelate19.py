if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import time,os,json
from pathlib import Path as P
keys='pgfault pgmajfault pswpin pswpout numa_hint_faults numa_pages_migrated pgmigrate_success tlb_remote_flush compact_stall compact_fail compact_success compact_daemon_wake thp_collapse_alloc oom_kill pgscan_direct pgscan_kswapd kswapd_low_wmark_hit_quickly pgsteal_direct'.split()
def read():
 z={k:int(v) for k,v in (line.split() for line in P('/proc/vmstat').read_text().splitlines())if k in keys}
 main=P('/proc/stat').read_text().splitlines()
 q=[int(v)for v in main[0].split()[1:]]
 for line in main:
  if line.startswith(('ctxt ','procs_running ','procs_blocked ','processes ')):
   k,v=line.split()
   z[k]=int(v)
 pr={c: [int(l.split('total=')[-1])for l in P('/proc/pressure/'+c).read_text().splitlines()]for c in ['cpu','memory','io']}
 pc={}
 for c in P('/proc').glob('[0-9]*/comm'):
  try:
   if not c.read_bytes().startswith(b'qemu-system-'):continue
   if not (c.parent/'cmdline').read_bytes().split(b'\0')[2].startswith(b'pglab-'):continue
   st=(c.parent/'stat').read_text().rsplit(')',1)[-1].split()
   pc[c.parent.name]=[int(st[x-3])for x in [10,12,14,15,43]]
  except (OSError,IndexError,ValueError):continue
 return [time.time(),q,z,pr,pc]
last=time.monotonic()
for i in range(450):
 print(json.dumps(read(),separators=(',',':')),flush=True)
 last+=1
 time.sleep(max(0,last-time.monotonic()))
