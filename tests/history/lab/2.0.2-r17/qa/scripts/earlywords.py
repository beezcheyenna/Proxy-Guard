if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,csv,collections
from pathlib import Path as P
rows=[['theme','screenshot','text','lines','breaks_in_word','short_last_line','word_break','height']]
for f in sorted(P('checks/interim').glob('*/words/ui.jsonl')):
 fw=f.parent.parent.name
 interesting=collections.defaultdict(list)
 for l in f.read_text().splitlines():
  d=json.loads(l)
  if d.get('result')=='review':print('review',fw,d['id'])
  if not d['id'].startswith('lines.'):continue
  k=d['id'][6:]
  for b in d['value']['buttons']:
   lines=b['lines']
   tail=len(lines)>1 and len(lines[-1])==1
   broken=len(b['cuts'])
   if broken or tail:interesting[k.split('-')[0]].append((k,' / '.join(lines)))
   rows.append([fw,k,b['label'],' / '.join(lines),broken,int(tail),b['wb'],b['h']])
 for lang,vs in interesting.items():
  print(fw,lang,len(vs),vs[:6])
with P('checks/文字折行.tsv').open('w') as f:csv.writer(f,delimiter='\t',lineterminator='\n').writerows(rows)
print('buttons',len(rows)-1,'split words',sum(bool(r[4])for r in rows[1:]),'orphan',sum(r[5]for r in rows[1:]))
