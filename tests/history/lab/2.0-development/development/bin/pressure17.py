if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import pathlib,sys,time,datetime,json
from pathlib import Path as P
def read():
 z={}
 for p in P('/proc').glob('[0-9]*/comm'):
  try:
   if 'qemu-system' not in p.read_text():continue
   a=(p.parent/'stat').read_text().split()
   n=(p.parent/'cmdline').read_bytes().split(b'\0')[2]
   if not n.startswith(b'pglab-'):continue
   z[n.decode()[6:]]=[int(a[t]) for t in [13,14,42,11]]
  except (OSError,IndexError):pass
 return list(map(int,P('/proc/stat').read_text().splitlines()[0].split()[1:])),z
pre,old=read()
for i in range(int(sys.argv[1])):
 time.sleep(.965)
 now,new=read();d=[y-x for x,y in zip(pre,now)]
 delta={k:[y-x for x,y in zip(old[k],new[k])] for k in old.keys()&new.keys()}
 print(json.dumps(dict(utc=time.time(),user=d[0]-d[8],guest=d[8],system=d[2],wait=d[4],idle=d[3],total=sum(d[:8]),guests=delta)),flush=True)
 pre,old=now,new
