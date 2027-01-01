if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
for src,dst in [('load5','dualload'),('fwproof','duallock')]:
 d=P('vm',dst)
 shutil.copytree(P('vm',src),d)
 f=d/'route.py';s=f.read_text().replace("Q.parent/'controls/runs'","Q.parent/'dual/runs'")
 f.write_text(s)
 f=d/'client'/'measure.py'
 s=f.read_text()
 where="  if trace:\n   rec=(O/(trial+'-timeline.tsv')).open('w')"
 plug="""  tids=[]
  for t in P('/proc',str(watcher),'task').iterdir():
   try:
    st=(t/'stat').read_text().rsplit(')',1)[1].split()
    tids.append((int(t.name),int(st[16]),int(st[37]),int(st[38])))
   except OSError:pass
  assert tids and all(t[1:]==(0,0,0) for t in tids)
  write('scheduling',trial=trial,workers=tids,mono=time.monotonic_ns(),guest=time.time_ns(),trace_signal=P('/sys/kernel/tracing/events/signal/signal_generate/id').is_file(),stat=P('/proc/stat').read_text().splitlines()[0])
"""
 assert s.count(where)==1
 s=s.replace(where,plug+where)
 compile(s,str(f),'exec');f.write_text(s)
 shutil.copy2('dual/meter3',d/'client'/'bench')
