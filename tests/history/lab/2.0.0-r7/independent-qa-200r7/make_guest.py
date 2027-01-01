if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from prepare import make
import sys,shutil,ast
from pathlib import Path as P
name=sys.argv[1];make(name)
d=P('scripts')/name
for f in sys.argv[2:]:
 shutil.copy2(f,d/'guest'/P(f).name)
 if f.endswith('.py'):ast.parse(P(f).read_text())
p=d/'runner.py';s=p.read_text()
key="  if self.scene=='smoke':";assert key in s
s=s.replace(key,"""  if self.scene.startswith('r7-'):
   flags=' '.join([self.fw,self.client,self.scene,*self.args])
   g.do('python3 -Bu /mnt/qa/guest/"""+sys.argv[2]+""" '+flags+' >/mnt/out/run.log 2>&1; r=$?; tail -c 800 /mnt/out/run.log; exit $r','r7-result.txt',1100)
   g.do('uci export proxy_guard >/mnt/out/end.uci; ubus -t 12 call proxy_guard status >/mnt/out/end.json; cat /proc/uptime','record.txt')
  elif self.scene=='smoke':""")
ast.parse(s);p.write_text(s)

