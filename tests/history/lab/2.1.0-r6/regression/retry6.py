if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,subprocess,time
from pathlib import Path as P
from suite import jobs
def stamp(*a):print(time.strftime('%FT%TZ',time.gmtime()),*a,flush=True)
for name in sys.argv[1:]:
 label,cmd,env=next(row for row in jobs if row[0]==name)
 assert ('end '+label+' 0 ') not in P('logs/jobs.log').read_text() and any('end '+label+' ' in z for z in P('logs/jobs.log').read_text().splitlines())
 attempt=1
 while P('logs/%s-retry%d.log'%(label,attempt)).exists():attempt+=1
 with P('logs/%s-retry%d.log'%(label,attempt)).open('x')as f:
  stamp('start',label,attempt)
  then=time.monotonic();r=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,env={**os.environ,**env})
  print(time.strftime('%FT%TZ',time.gmtime()),'end',label,r.returncode,round(time.monotonic()-then),file=f)
  stamp('end',label,r.returncode,attempt)
