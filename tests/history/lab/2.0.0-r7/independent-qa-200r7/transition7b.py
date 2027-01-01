if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import shutil
from pathlib import Path as P
kit=P('scripts/transition7b');shutil.copytree('scripts/transition7',kit)
p=kit/'guest/suite.py';s=p.read_text()
assert s.count("   checktransition('reload')")==1 and s.count("gate('reloaded-stable','allowing'")==1
s=s.replace("   checktransition('reload')","""   apply({'enabled':0,'boot_guard':0})
   gate('off-control','off',expected,48)
   checktransition('reload')""").replace("gate('reloaded-stable','allowing'","gate('reloaded-stable','off'")
compile(s,'suite.py','exec');p.write_text(s)
