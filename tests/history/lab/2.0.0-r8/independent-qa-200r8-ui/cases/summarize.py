if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,json,re
fail=False
for name in sys.argv[1:]:
 d=P('logs')/name
 rows=list(map(json.loads,(d/'results.jsonl').read_text().splitlines()))
 with (d/'summary.tsv').open('w')as f:
  print('name','status','seconds','message',sep='\t',file=f)
  for row in rows:
   s=(d/(row['name']+'.txt')).read_text()
   ok=row['rc']==0 and (row['name'].endswith('.build') or 'PASS' in s)
   if 'i18n_test.js' in row['name']:ok=ok and s.count('PASS')==3 and 'zh-cn, en, ja, ru, fa' in s
   if not ok:fail=True
   print(row['name'],'passed' if ok else 'review',row['seconds'],' | '.join(s.splitlines()[-2:])[:300].replace('\t',' '),sep='\t',file=f)
 rows_ok=[row for row in rows if row['rc']==0];tests=[row for row in rows if not row['name'].endswith('.build')]
 print(name, len(rows_ok),'/',len(rows),'commands',sum(r['rc']==0 for r in tests),'/',len(tests),'test runs', len(set(re.sub('^(?:[a-z]{2})?2[45]-','',r['name']) for r in tests)),'unique tests')
 for r in rows:
  if r['rc']:print('review',r['name'],r['rc'])
 if name in ('third','replay'):assert len(rows)==70 and len(tests)==67
sys.exit(int(fail))
