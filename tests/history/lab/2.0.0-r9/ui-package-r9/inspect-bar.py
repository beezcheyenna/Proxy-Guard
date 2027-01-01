if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json
for f in sorted(P('runs').glob('*/case.json')):
 m=json.loads(f.read_text())
 if not m['code'].startswith('upgrade-'):continue
 print(m['code'],m['result'])
 p=f.parent/'browser/evidence/ui.jsonl'
 if p.exists():
  for e in map(json.loads,p.read_text().splitlines()):
   k=e['id'];v=e['value']
   if k.startswith(('toolbar.before','toolbar.after')):print(k,*[v[x]for x in ['boxWidth','contentWidth','scrollLeft','cut','focused','hit']])
   elif k.startswith(('toolbar.diagnostic','toolbar.closed','mobile.click','mobile.added','mobile.removed','invalid.requests','writes.seen','verdict','observer-error'))or e.get('result')=='review':print(k,str(v)[:150])
