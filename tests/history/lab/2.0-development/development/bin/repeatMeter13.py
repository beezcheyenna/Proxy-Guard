if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,subprocess as sp,time,sys
w=P(os.environ['W']);o=P(os.environ['out']);name=sys.argv[1]
assert w==P.cwd() and o==w/'artifacts/v13'
assert name in ('socksSolo','compareSolo','wireSolo','ports','latency','perf','perf4')
def sample():
 cpu=list(map(int,P('/proc/stat').read_text().splitlines()[0].split()[1:]))
 q=[]
 for f in P('/proc').glob('[0-9]*/comm'):
  try:
   if not f.read_text().startswith('qemu-system-'):continue
   typ=(f.parent/'cmdline').read_bytes().split(b'\0')[2]
   q.append((f.parent.name,typ.decode()[6:] if typ.startswith(b'pglab-')else 'other'))
  except (OSError,UnicodeError,IndexError):continue
 return dict(t=time.time(),c=cpu,q=sorted(q))
with (w/'logs'/('during-'+name+'-v13.jsonl')).open('x') as f:
 def row():
  v=sample();print(json.dumps(v,separators=(',',':')),file=f,flush=True)
  return v
 start=row()
 if name!='perf':assert not start['q']
 child=sp.Popen(sys.argv[2:],stdin=sp.DEVNULL)
 while True:
  try:
   rc=child.wait(timeout=.75)
   row()
   break
  except sp.TimeoutExpired:row()
 sys.exit(rc)
