if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,os,subprocess as sp,concurrent.futures as cf,time,shlex
from pathlib import Path as P
os.umask(0o077)
assert P.cwd().name=='arm'
tag=sys.argv[1];assert tag.isalnum()
work=[(v,c) for c in ('a53','a72','a76') for v in ('24','25') if len(sys.argv)==2 or v+'-'+c in sys.argv[2:]]
assert (P('../READY').is_file() and P('reference.json').is_file())
assert work and os.environ.get('ARM_WORKERS','2') in ('1','2')
def one(item):
 v,c=item;group='arm-'+tag+'-'+v+'-'+c
 cmd=['python3','-Bu','delta.py','arm'+v,'none','arm-check',c]
 with open('logs/'+group+'.txt','x')as f:
  print('CAP7=8 GROUP7='+group,shlex.join(cmd),file=f,flush=True)
  rc=sp.run(cmd,env=dict(os.environ,GROUP7=group,CAP7='8'),stdout=f,stderr=sp.STDOUT).returncode
 print(time.strftime('%FT%TZ',time.gmtime()),group,rc,flush=True)
 return rc
with cf.ThreadPoolExecutor(max_workers=int(os.environ.get('ARM_WORKERS','2')))as ex:results=list(ex.map(one,work))
sys.exit(int(any(results)))
