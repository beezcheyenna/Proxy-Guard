if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,struct,sys
for d in sorted(P('output/playwright').glob('*/*')):
 if not (d/'ui.jsonl').exists():continue
 names=sorted(d.glob('*.png'))
 print(d,len(names))
 for v in map(json.loads,(d/'ui.jsonl').read_text().splitlines()):
  if v['id'].startswith(('exception','error.','complete','issues','miss','hidden-','skip-private-')) or v.get('result')=='review':print(v['id'],str(v['value'])[:128])
