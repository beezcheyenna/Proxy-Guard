if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import json
rows=['system\tview\tcode\tlabelHeight\tcheckboxHeight\talignTo\tcenterDelta']
for d in sorted(Path('../output/playwright').glob('*/*')):
 if d.parent.name not in ('timing','forms','langs') or not (d/'geometry.jsonl').exists():continue
 for r in map(json.loads,(d/'geometry.jsonl').read_text().splitlines()):
  for code,b,c,*extra in r['ui']['flags']:
   # Mobile stacks the description below both. In two columns, the flag starts on line one.
   first = r['screen'][0]>760 and b[3]>25
   height=(21.0 if d.name=='is24' else 19.5) if first else b[3]
   delta=round(c[1]+c[3]/2-b[1]-height/2,2)
   rows.append('\t'.join(map(str,[d.name,r['id'],code,b[3],c[3],'first-line' if first else 'label',delta])))
Path('checks/checkbox.tsv').write_text('\n'.join(rows)+'\n')
print('checkboxes',len(rows)-1,'max delta',max([abs(float(v.split('\t')[-1])) for v in rows[1:]],default=0))
for s in [v for v in rows[1:] if abs(float(v.split('\t')[-1]))>1][:5]:print(s)
