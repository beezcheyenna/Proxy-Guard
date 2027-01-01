if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
import tarfile,hashlib,csv,os,sys,json
out=P('proof')
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
items={}
def add(f,name):
 if f.is_file() and not f.is_symlink():items[name]=f
for c in sorted(P('vm/runs').glob('*/case.json')):
 v=json.loads(c.read_text());h=c.parent
 if v['result']=='in-progress':continue
 # No guest configs, keys, packet contents, console logs or proxy account records in the timing subset.
 fw=h/v['fw'];d=fw/'evidence'
 for f in [c,fw/'base.txt',fw/'profile.txt',fw/'proxy_guard_observe.so.txt',fw/'fast-watch.uc.txt',fw/'fast-state.uc.txt']:
  add(f,'vm/runs/'+str(f.relative_to(P('vm/runs'))))
 for pattern in ['steps.tsv','obs-*.tsv','*-measure.json','*-timeline.tsv','*-stderr.txt','cpu.jsonl','after.jsonl','tracer.jsonl','contention.jsonl','pretrial.jsonl','counters.jsonl']:
  for f in d.glob(pattern):add(f,'vm/runs/'+str(f.relative_to(P('vm/runs'))))
for f in [P('vm/logs/vm.jsonl'),P('candidate/SHA256SUMS'),*P('.').glob('*.py'),*P('.').glob('*.c'),P('review.sh'),*P('.').glob('compile*.sh'),*P('logs').glob('*.txt')]:
 add(f,str(f))
for variant in ('clean','quick','profile','paired'):
 for name in ('lease-early.h','lease-watch.h','observe.c','permit.c','qa-time.h'):
  f=P('diag-'+variant)/name;add(f,str(f))
for d in P('vm').iterdir():
 if d.is_symlink() or not d.is_dir():continue
 for name in ['runtime.py','route.py','vmguard.py','client/measure.py','client/init.sh']:
  f=d/name;add(f,str(f))
snapshot=out/'measurements.tar.xz'
with tarfile.open(snapshot,'w:xz',preset=3,dereference=True) as tar:
 for name,f in sorted(items.items()):
  info=tar.gettarinfo(str(f),arcname=name)
  assert info.isfile() and not info.issym()
  info.uid=info.gid=0;info.uname=info.gname='';info.mode=0o600
  with f.open('rb') as stream:tar.addfile(info,stream)
print(len(items),snapshot.stat().st_size,'bytes')
(out/'measurements.sha256').write_text(''.join(sha(f)+'  '+name+'\n'for name,f in sorted(items.items())))
(out/'SHA256SUMS').write_text(''.join(sha(f)+'  '+f.name+'\n'for f in sorted(out.iterdir()) if f.is_file() and f.name!='SHA256SUMS'))

