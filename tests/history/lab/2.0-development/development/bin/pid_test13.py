if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import ast
from pathlib import Path as P
import json
# Evaluate only the test's process-observation functions with a fake clock.
t=P('opt/proto/procd2.py').read_text()
old,=[node for node in ast.walk(ast.parse(t)) if isinstance(node,ast.Lambda) and 'ident(daemon())!=old' in ast.get_source_segment(t,node)]
pid_reads=iter((91,None))
seen={91:'91:3430',92:'92:6712',93:'93:7714',94:'94:8125',95:'95:9453'}
prior=eval(compile(ast.Expression(old),'<check>','eval'),dict(old=seen[91],daemon=lambda:next(pid_reads),ident=seen.get))()
assert prior is True
src=P('opt/pg13/procd2.py').read_text()
class Clock:
 t=0
 def monotonic(self):return self.t
 def sleep(self,n):self.t+=n
def exercise(ready):
 clock=Clock()
 def daemon():
  if clock.t<.1:return 91
  if clock.t<.4:return None
  return 92
 def service():
  ins={k:dict(running=True,pid=i,respawn=dict(retry=5 if clock.t>=ready or i!=95 else 0))for i,k in enumerate(('instance1','supervisor','heartbeat','fast_watch'),92)}
  return {'proxy-guard':{'instances':ins}}
 env=dict(time=clock,daemon=daemon,ident=seen.get,live_service=service,expect_old=False)
 exec(compile(src[src.index('roles=('):src.index('def snapshot_frozen')],'<test functions>','exec'),env)
 x,v,m=env['replacement'](seen[91],25)
 assert len(m)==(2 if ready<25 else 1)
 if ready<25:
  assert x==seen[92] and len(m[-1]['supervised'])==4 and ready<=clock.t<25
 else:assert x is None and clock.t>=25
 return dict(complete=bool(x),elapsed=round(clock.t,3),supervised=len(m[-1]['supervised']))
print(json.dumps(dict(double_read_accepted_disappearing_pid=prior,joined=exercise(5),incomplete=exercise(30))))
