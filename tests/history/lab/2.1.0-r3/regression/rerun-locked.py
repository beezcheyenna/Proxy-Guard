if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from suite import jobs,run
from concurrent.futures import ThreadPoolExecutor
cases=[(k+'-held', [part.replace('vm/contention/','vm/fwproof/') for part in cmd],env)for k,cmd,env in jobs if k.startswith('contention0-')]
assert len(cases)==4
with ThreadPoolExecutor(4)as pool:out=list(pool.map(run,cases))
print('under lock checked',out)
assert out==[0]*4
