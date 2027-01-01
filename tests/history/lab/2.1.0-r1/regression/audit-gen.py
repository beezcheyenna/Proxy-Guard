if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
import json,sys,os
old=P(os.environ['PREV'])
s=(old/'audit.py').read_text()
s=s.replace("candidate=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec' and prior=='5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c'","candidate==read(P('candidate/result.json'))['sha256']=='d4a0ee4f706b9a168220cfdb132f87c22aa2b760ec84695a085299f589a20fb9' and prior=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec'")
s=s.replace("['vm','ui/vm','client'", "['pw27','vm','ui/vm','client'")
s=s.replace("assert inst['release']==23","assert inst['release']==1 and inst['package']=='2.1.0-1'\n   assert c['tests'] and not any(c['tests'].values())")
s=s.replace("assert c['r22']==prior;h=c['r23']","assert c['r23']==prior;h=c['candidate']\n   assert c['steps'] and not any(c['steps'].values())")
s=s.replace("('2.0.2-r22' if ctrl else '2.0.2-r23')","('2.0.2-r23' if ctrl else '2.1.0-r1')")
s=s.replace("{'vm':8,'ui/vm'", "{'pw27':6,'vm':8,'ui/vm'")
s=s.replace("assert seen==Counter({'executed':49}) and len(checked)==51","assert seen==Counter({'executed':55}) and len(checked)==57")
s=s.replace("for q in ['vm','ui/vm']:","ram=P(P('logs/work').read_text().strip())\n for path in [ram/'machine',ram/'ui']:assert not list(path.iterdir())\n for q in ['vm','ui/vm']:")
s=s.replace("if '--final'in sys.argv:", "if '--final'in sys.argv:")
P('audit.py').write_text(s)

