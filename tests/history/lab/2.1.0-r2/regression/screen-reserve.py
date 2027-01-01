if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import fcntl,sys,subprocess,time
while True:
 slots=[]
 for idx in range(8):
  f=P('vm/staging','slot'+str(idx)).open('a')
  try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);slots.append(f)
  except BlockingIOError:f.close()
  if len(slots)==2:break
 if len(slots)==2:break
 for f in slots:f.close()
 time.sleep(1)
print('two slots for browser and firmware',flush=True)
sys.exit(subprocess.run(['bash','panels.sh']).returncode)
