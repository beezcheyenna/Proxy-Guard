if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from wire import *
def one(i,v):
 r=send('fresh'+str(i),v,'tcp',.45)
 write('fresh',**r)
with cf.ThreadPoolExecutor(64) as pool:
 i=0
 while not (D/'end-watch').exists():
  i+=1
  for v in '46':pool.submit(one,i,v)
  time.sleep(.025)
