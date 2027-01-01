if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
kit=P('scripts/perfb');shutil.copytree('scripts/perf',kit)
lua=kit/'guest/rotate.lua'
lua.write_text("package.path='/usr/lib/?.lua;'..package.path\n"+lua.read_text())
p=kit/'guest/perf7.py';s=p.read_text()
s=s.replace(" verify('rotation',1)",""" counts=[]
 for path in paths[:2]:
  rows=[r['message'] for r in lines(path) if r]
  counts.append([len(rows),rows[:1],rows[-1:]])
 seq=[r['message'] for path in paths[:2] for r in lines(path) if r]
 check('rotate.retained',seq==['rotation-%04d'%j for j in range(276-len(seq),276)] and len(seq)>140,True,str(counts))
 write('rotated7',records=counts,sizes=cut)
 verify('rotation',1)
""")
s=s.replace('stop.wait(.10)','stop.wait(.018 if label=="small" else .10)')
s=s.replace("if n not in ('lua','lua5.1','rpcd','uhttpd','proxy_guard','ubus'):continue","if n not in ('lua','lua5.1','rpcd','uhttpd','proxy_guard','ubus'):\n      if not n.startswith(('lua','proxy')):continue")
p.write_text(s)

