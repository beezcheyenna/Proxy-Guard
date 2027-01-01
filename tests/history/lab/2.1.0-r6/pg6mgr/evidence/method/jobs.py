if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,subprocess as sp,concurrent.futures as cf,time
def run(spec):
 tag,arm,route,fw,core,act,count,n,check=spec.split()
 ts=lambda:time.strftime('%FT%TZ',time.gmtime())
 print(ts(),'start',tag,flush=True)
 with open('logs/'+tag+'.log','x') as f:
  rc=sp.run(['python3','-Bu','vm/'+route+'/route.py',fw,core,'candidate',act,count,n,check],env={**os.environ,'ARM':arm,'TAG':tag,'CMPREV':'6'},stdout=f,stderr=sp.STDOUT).returncode
 P('logs/'+tag+'.rc').write_text(str(rc))
 print(ts(),'end',tag,rc,flush=True);return rc
with cf.ThreadPoolExecutor(6) as tp:r=list(tp.map(run,sys.argv[1:]))
print('passed',r.count(0),'/',len(r));sys.exit(any(r))
