if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,time,json,statistics
from pathlib import Path as P
assert os.geteuid()==0 and P('/etc/pgvm-fixture').is_file() and P('/.proxy-guard-test-root').is_file()
start=time.monotonic()
while time.monotonic()<55:time.sleep(.5)
rows=[]
for i in range(31):
 pids={}
 for f in P('/var/run/proxy-guard').glob('*.pid'):
  try:
   pid=f.read_text().strip()
   if not pid.isdecimal():continue
   p=P('/proc')/pid;st=(p/'stat').read_text().split(') ')[1].split();rss=int(st[21])*os.sysconf('SC_PAGESIZE')//1024
   pids[f.stem]=[int(pid),rss,int(st[11])+int(st[12])]
  except (ValueError,OSError,IndexError):pass
 mem={l.split(':')[0]:int(l.split()[1])for l in P('/proc/meminfo').read_text().splitlines()if l.startswith(('MemAvailable:','MemFree:','MemTotal:','Slab:'))}
 cpu=list(map(int,P('/proc/stat').read_text().splitlines()[0].split()[1:9]))
 rows.append([time.monotonic(),mem,cpu,pids])
 if i<30:time.sleep(2)
before=rows[0][2];after=rows[-1][2]
tot=sum(after)-sum(before);busy=tot-(after[3]-before[3])-(after[4]-before[4])
print(json.dumps(dict(elapsed=rows[-1][0]-rows[0][0],mem_available_kib=statistics.median(x[1]['MemAvailable']for x in rows),vm_cpu_busy_pct=round(busy*100/tot,3),pg_rss_sum_kib=statistics.median(sum(s[1] for s in x[3].values())for x in rows),samples=rows)))
