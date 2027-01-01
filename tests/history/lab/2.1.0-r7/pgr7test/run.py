if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,subprocess as sp,time,concurrent.futures as cf,threading
mu=threading.Lock()
def note(*args):
 with mu:print(time.strftime('%FT%TZ',time.gmtime()),*args,flush=True)
def run(z):
 label,script,loops=z.split(':')
 out=P('logs',label+'.log')
 env=dict(os.environ,TRIAL7=label,CMPREV='7')
 args=['python3','-Bu','vm/'+script+'/route.py','ow24','p2s','candidate','tproxy',loops]
 note('start',label)
 with out.open('x')as f:
  code=sp.run(args,env=env,stdout=f,stderr=sp.STDOUT).returncode
 P('logs',label+'.rc').write_text(str(code)+'\n')
 note('end',label,code)
 return code
with cf.ThreadPoolExecutor(4)as pool:
 a=list(pool.map(run,sys.argv[1:]))
note('done',a);sys.exit(any(a))
