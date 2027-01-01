if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from wire import write,clock
from pathlib import Path as P
import time
def sample(stop):
 t=clock();prev=t;tick=0
 while not stop.is_set():
  now=clock()
  try:
   if now-prev>.24:write('delay',gap=now-prev)
   prev=now
   if now>=tick:
    tick=now+1
    def cpu(k):
     p=P('/proc/pressure/'+k);return p.read_text().splitlines()[0]if p.is_file()else ''
    write('cpu',wall=time.time(),stat=P('/proc/stat').read_text().splitlines()[0],load=P('/proc/loadavg').read_text().strip(),mem=int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0]),cpu=cpu('cpu'),io=cpu('io'))
  except Exception as e:write('meter-error',what=str(e)[:100])
  stop.wait(.13)
