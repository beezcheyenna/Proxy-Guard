if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import json,tempfile,time,threading,traceback,hashlib,os
w=Path.cwd()
assert w==Path(os.environ['W']) and w.name=='next17'
src=w/'opt/proto/extendedState14.py'
code=src.read_text()
with tempfile.TemporaryDirectory(dir=w/'tmp') as root:
 D=Path(root);samples=D/'runtime';samples.mkdir()
 code=code[code.index('sample_keys={'):code.index('original=None')].replace("Path('/var/run/proxy-guard')","samples")
 exec(code)
 assert len(sample_keys)==8
 for k in sample_keys:
  (samples/(k+'.json')).write_text('{}')
 def update(active):
  data=dict(holding=active,phase='normal' if not active else 'blocked',gate_ok=not active,lease_write={'result':'applied','attempt_ms':13,'lock_wait_ms':11,'revocation':active},extra='unlisted')
  tmp=samples/'incoming';tmp.write_text(json.dumps(data));tmp.replace(samples/'fast.json')
 update(False)
 th=threading.Thread(target=observer)
 th.start()
 try:
  for state in [True,False,True]:
   time.sleep(.73);update(state)
  time.sleep(.7)
 finally:
  watch_stop.set();th.join()
 frames=[json.loads(t)for t in (D/'passive.jsonl').read_text().splitlines()]
 assert all(len(v)==10 and v[7][9:12]==['applied',13,11] and v[7][2]==v[7][13]and v[7][3]!=v[7][2] for v in frames)
 assert sum(a[7][2]!=b[7][2]for a,b in zip(frames,frames[1:]))==3
 assert not stream['misses']and stream['completed'] and 'unlisted'not in (D/'passive.jsonl').read_text()
 print('offline observer lifecycle',len(frames),'three transitions','max read ms',stream['max_read_ms'],hashlib.sha256(src.read_bytes()).hexdigest())
