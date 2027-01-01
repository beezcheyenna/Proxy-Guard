if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,subprocess,time,concurrent.futures as cf,threading
mu=threading.Lock()
def log(*a):
 with mu:print(time.strftime('%FT%TZ',time.gmtime()),*a,flush=True)
def run(spec):
 name,rev,fw,combo,scene,n,jobs,check=spec.split()
 log('start',name)
 with P('logs/cmp-'+name+'.log').open('x')as f:
  res=subprocess.run(['python3','-Bu','vm/matched/route.py',fw,combo,'candidate',scene,n,jobs,check],env={**os.environ,'CMPREV':rev,'TRIAL7':name},stdout=f,stderr=subprocess.STDOUT)
 log('end',name,res.returncode);return res.returncode
with cf.ThreadPoolExecutor(4)as pool:
 result=list(pool.map(run,sys.argv[1:]))
log('PASSED',result.count(0),'of',len(result));sys.exit(any(result))
