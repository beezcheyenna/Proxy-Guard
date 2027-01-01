if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import time,os,sys,json
w=P(os.environ['W']);o=P(os.environ['out'])
assert w==P.cwd() and o==w/'artifacts/v13'
keys='numa_pte_updates numa_huge_pte_updates numa_hint_faults numa_hint_faults_local numa_pages_migrated pgmigrate_success pgmigrate_fail pgmajfault pswpin pswpout thp_fault_alloc thp_split_pmd'.split()
def measure():
 cpu=[int(k)for k in P('/proc/stat').read_text().splitlines()[0].split()[1:]]
 stats={k:int(v)for k,v in map(str.split,P('/proc/vmstat').read_text().splitlines())if k in keys}
 q={}
 for name in P('/proc').glob('[0-9]*/comm'):
  try:
   if not name.read_text().startswith('qemu-system-'):continue
   cm=(name.parent/'cmdline').read_bytes().split(b'\x00')[2]
   if not cm.startswith(b'pglab-'):continue
   row=(name.parent/'stat').read_text().rsplit(')',1)[1].split()
   # user, system, guest ticks, minor faults, major faults
   q[cm[6:].decode()]=[int(row[n-3])for n in [14,15,43,10,12]]
  except (IndexError,OSError):continue
 return dict(utc=time.time(),cpu=cpu,vm=stats,q=q)
def record():
 start=time.monotonic()
 for j in range(int(sys.argv[1])*2):
  print(json.dumps(measure(),separators=(',',':')),flush=True)
  time.sleep(max(.1,.5*(j+1)+start-time.monotonic()))
record()
