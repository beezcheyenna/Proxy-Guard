if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
for d,n in [('lock5','observeOC'),('load5','observe6'),('series','observe0')]:
 a=P('vm')/n
 shutil.copytree(P('vm')/d,a)
 b=a/'client'
 shutil.copy2('meter',b/'bench')
 p=b/'measure.py';s=p.read_text()
 if n=='observeOC':
  shutil.copy2('vm/load5/client/watch-time',b/'watch-time')
  s=s.replace("  with (O/(trial+'-stderr.txt')).open('w')as err:",'''  watcher=int(P('/var/run/proxy-guard/fast_watch.pid').read_text())
  rec=(O/(trial+'-timeline.tsv')).open('w')
  tracer=sp.Popen(['/mnt/qa/guest/watch-time',str(watcher),str(pid),'435'],stdout=rec)
  with (O/(trial+'-stderr.txt')).open('w')as err:''')
  s=s.replace("  s=fast();print('after'",'''  tracecode=tracer.wait(timeout=4);rec.close()
  write('tracer',trial=trial,returncode=tracecode)
  s=fast();print('after' ''')
  assert 'tracecode=' in s
 if n=='observe0':s=s.replace('one(rep,rep%3!=1,','one(rep,True,')
 compile(s,str(p),'exec')
 p.write_text(s)

