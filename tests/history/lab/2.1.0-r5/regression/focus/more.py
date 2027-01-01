if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,time,subprocess,shutil,threading
from pathlib import Path as P
from concurrent.futures import ThreadPoolExecutor
assert os.environ['PGLABVER']=='2.1.0-r5'
def job(args):
 cmd=args.split();label=cmd.pop(0)
 print(time.strftime('%FT%TZ',time.gmtime()),'start',label,flush=True)
 with (P('logs')/('focus-'+label+'.log')).open('x')as f:
  r=subprocess.run(['python3','-Bu',('vm/'+cmd.pop(0)+'/route.py') if not cmd[0].endswith('.py') else cmd.pop(0),*cmd],stdout=f,stderr=subprocess.STDOUT)
 print(time.strftime('%FT%TZ',time.gmtime()),'end',label,r.returncode,flush=True)
 return r.returncode
jobs=sys.argv[1:]
with ThreadPoolExecutor(max_workers=4)as pool:rc=list(pool.map(job,jobs))
print('fulfilled',rc.count(0),'of',len(rc));sys.exit(any(rc))
