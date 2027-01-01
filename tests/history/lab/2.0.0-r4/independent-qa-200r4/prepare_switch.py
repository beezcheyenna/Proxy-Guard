if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
s=P('extras/ui4/switch_evidence.py').read_text()
assert s.count("case('uitime',2)")==1
s=s.replace("case('uitime',2)","case('uitime',2),case('uicheck',2)")
P('extras/ui4/switch_full.py').write_text(s)

