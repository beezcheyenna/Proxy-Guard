if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil,os
for frm,to in [('matched','mtrace'),('renewcheck','rtrace')]:
 base=P('vm')/to
 shutil.copytree(P('vm')/frm,base)
 f=base/'client/measure.py'
 s=f.read_text().replace("if scene=='allmgr':plan=['manager']","assert mids and core in pids; plan=['manager']")
 s=s.replace('print(\'PASS forwarding and exit\')',"""st=wait_state('allowing',90)
 assert st.get('enforcement')=='allowing'
 assert procstat(core)
 write('mgr_revalidated',trial=trial,core=core)
 print('PASS forwarding and exit')""")
 if to=='rtrace':
  shutil.copy2('vm/matched/client/bench',base/'client/bench')
  s=s.replace('[600,320,600,180,600,410,600,0][rep]','([600,320,600,180,600,410,600,0]*2)[rep]')
 compile(s,str(f),'exec')
 f.write_text(s)

