if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,time,sys,os
limit=time.monotonic()+780
active={}
for p in P('series/runs').glob('*/case.json'):
 c=json.loads(p.read_text());v=c[c['fw']];pid=v['pid']
 path=P('/proc')/str(pid)
 if c['result']!='in-progress' or not path.is_dir():continue
 if v['command'][2].encode() not in (path/'cmdline').read_bytes().split(b'\0'):continue
 # Top three active QEMU workers for this run only. No host tuning.
 workers=sorted((int((w/'schedstat').read_text().split()[0]),w) for w in (path/'task').iterdir())[-3:]
 active[pid]=([a[1]/'schedstat' for a in workers], (p.parent/'host-times.txt').open('w'), p.parent/c['fw']/'console.log',0)
 print(p.parent.name,pid,[w[1].name for w in workers])
while active and time.monotonic()<limit:
 for pid in list(active):
  paths,f,con,num=active[pid]
  try:
   t=time.time_ns()
   vals=[p.read_text().strip() for p in paths]
   size=con.stat().st_size
   print(t,size,*vals,file=f)
   if size!=num:f.flush();active[pid]=(paths,f,con,size)
  except OSError:
   f.close();del active[pid]
 time.sleep(.02)
