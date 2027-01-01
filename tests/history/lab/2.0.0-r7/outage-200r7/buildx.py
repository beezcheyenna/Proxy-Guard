if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
src=P('scripts/replay')
dst=P('scripts/extend')
shutil.copytree(src,dst)
f=dst/'guest/suite.py';s=f.read_text();sp="  if 'focus'in options:"
assert s.count(sp)==1
s=s.replace('def exercise():',P('isolate.py').read_text()+'\ndef exercise():').replace(sp, "  if 'isolated'in options:\n   isolate7();return\n"+sp)
s=s.replace(" for n in ['native','bursts','slow','static','coredns','fixed','builtin']:"," for n in ['native','bursts','slow','static','coredns','fixed','builtin','multi']:")
f.write_text(s)
for name in ['activity.py','wire.py']:
 f=dst/'guest'/name;s=f.read_text();assert '100 if (D/'in s
 s=s.replace('100 if (D/', '223 if (D/')
 if name=='activity.py':s=s.replace('(.75 if bursts else 1.61)',"(.27 if active and (D/'multi').is_file() else .75 if bursts else 1.61)")
 f.write_text(s)
for file in dst.rglob('*.py'):compile(file.read_text(),str(file),'exec')

