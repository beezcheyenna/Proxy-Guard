if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import case,sys,os,json,hashlib,zlib,base64,shlex,time
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out'])
fw=sys.argv[1]
assert fw in ('ow24','ow25','im24','im25','is24','is25')
assert w==P.cwd() and o==w/'artifacts/v14' and w.name=='verified17'
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
assert sha(o/'gnu17-set/SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
program="""import os,sys,json,time,hashlib,runpy
from pathlib import Path as P
assert P('/mnt/pg-evidence').is_mount()and P('/etc/pgvm-fixture').is_file()and P('/.proxy-guard-test-root').is_file()
assert P.cwd()==P('/mnt/pg-test/tests')
p=P('native_engine_fault.py')
assert hashlib.sha256(p.read_bytes()).hexdigest()=='@script'
import native_heartbeat_api as api
original=api.wait
report=[]
def timed(fn,*args,**kw):
 if fn.__name__!='revoked':return original(fn,*args,**kw)
 q=sys._getframe(1).f_locals
 a={'role':q['role'],'pause':q['stop'],'started':q['started'],'utc':time.time(),'limit':q['limit'],'samples':[]}
 report.append(a)
 def inspect_sets():
  t=time.monotonic()
  y=fn()
  a['samples'].append([t,time.monotonic(),y])
  return y
 try:
  resolved=original(inspect_sets,*args,**kw)
  a['returned']=time.monotonic()
  return resolved
 except AssertionError:
  a['interrupted']=time.monotonic()
  a['first_read_after_timeout']=bool(fn())
  raise
api.wait=timed
try:runpy.run_path(str(p),run_name='__main__')
finally:P('/mnt/pg-evidence/engine-poll26.json').write_text(json.dumps(report))
""".replace('@script',sha(w/'src/tests/native_engine_fault.py'))
compile(program,'timed-guest','exec')
p=base64.b64encode(zlib.compress(program.encode(),9)).decode()
original=case.step
def step(g,key,cmd,limit=550):
 if key=='test':
  assert cmd.strip()=='PG_TEST_CHECK_MODE=public python3 -B -u native_engine_fault.py'
  g.rec.update(clock_test=sha(w/'src/tests/native_engine_fault.py'),clock_script=sha(P(__file__)),clock_host_cpus=sorted(os.sched_getaffinity(0)))
  cmd=cmd.replace('native_engine_fault.py','-c '+shlex.quote('import zlib,base64;exec(zlib.decompress(base64.b64decode('+repr(p)+')))'))
 return original(g,key,cmd,limit)
case.step=step
g=case.execute(fw,'engine_fault','pwx','public')
d=g.ev/'evidence'
z=json.loads((d/'engine-poll26.json').read_bytes())
for r in z:
 print(r['role'],r['pause'],len(r['samples']),round((r.get('returned')or r.get('interrupted'))-r['started'],3),r.get('first_read_after_timeout',''))
assert g.rec['ok']and g.rec['powered_off']and not g.rec['status']and len(z)==6
for r in z:assert r['samples'][-1][-1]and r['returned']-r['started']<r['limit']
print('PASS original engine lifecycle checks and 6 observed revocations')
