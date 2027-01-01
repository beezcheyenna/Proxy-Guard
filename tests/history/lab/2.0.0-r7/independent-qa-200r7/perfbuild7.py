if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil,ast
d=P('scripts/perf')
for f in ['svc7.py','perf7.py','rotate.lua']:
 shutil.copy2(f,d/'guest'/f)
 if f.endswith('.py'):ast.parse(P(f).read_text())
p=d/'ui_run.py';s=p.read_text();key="\n b=Machine(case,'browser',";assert key in s
s=s.replace(key,"\n g.do('python3 -Bu /mnt/qa/guest/perf7.py '+case.args[0]+' > /mnt/out/run.log 2>&1; r=$?;tail -c 490 /mnt/out/run.log;exit $r','workload.txt',252)"+key,1)
ast.parse(s);p.write_text(s)

