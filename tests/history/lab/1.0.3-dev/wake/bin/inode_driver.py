if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
s=P(os.environ['S'])
src=(s/'loadsample.py').read_text()
ins=r"""
def backend():
 for d in P('/proc').glob('[0-9]*'):
  try:
   if (d/'comm').read_text().strip()=='xray' and b'/tmp/pg-offline-fixture/backend.json' in (d/'cmdline').read_bytes():return d
  except OSError: pass
 raise RuntimeError('backend unavailable')
def owned(proc):
 out={}
 for f in (proc/'fd').iterdir():
  try:q=os.readlink(f)
  except OSError:continue
  if q.startswith('socket:['):out[q[8:-1]]=int(f.name)
 return out
def trace(proc):
 when=clock(); ports={}
 for ln in (proc/'net/udp').read_text().splitlines()[1:]:
  a=ln.split()
  if a[1].split(':')[0]=='0200580A' and a[2]=='00000000:0000':
   p=int(a[1].split(':')[1],16)
   ports.setdefault(p,set()).add(a[9])
 dup={p:sorted(z)for p,z in ports.items() if len(z)>1}
 append('relay-inodes.jsonl',dict(pid=proc.name,t=when,end=clock(),ports=len(ports),dup=dup))
 return dup
"""
src=src.replace('def stage(name):',ins+'\ndef stage(name):\n proc=backend()\n print("backend",proc,flush=True)\n save("backend.json",dict(pid=proc.name,version=cmd("/usr/bin/xray","version").stdout,sha256=hashlib.sha256((proc/"exe").read_bytes()).hexdigest()))')
src=src.replace('  for proc in P(', '  trace(proc)\n  for proc2 in P(')
a=src.index('  for proc2 in P(');b=src.index('  for jj in range(5):',a)
src=src[:a]+src[a:b].replace('(proc/','(proc2/').replace(',proc.name',',proc2.name')+src[b:]
src=src.replace(' assert sender.returncode==0',''' assert sender.returncode==0
 dup=trace(proc)
 before=owned(proc)
 live=trace(proc)
 after=owned(proc)
 both={p:{i:before[i]for i in ids if i in before and before[i]==after.get(i)}for p,ids in live.items() if dup.get(p)==ids}
 save("confirmed-inodes.json",{p:m for p,m in both.items() if len(m)>1})
 print("simultaneous ports",len(both),flush=True)''')
compile(src,'xraysame','exec')
(s/'xraysame.py').write_text(src)
