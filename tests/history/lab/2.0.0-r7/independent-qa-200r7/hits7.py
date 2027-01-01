if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
for i in sys.argv[1:]:
 if not i in files: continue
 root,c,d,b=load(i);print(i,c['result'])
 h=defaultdict(list)
 for r in lines(b/'ui.jsonl'):
  k=r['id']
  if k.endswith('.hit-test'):h[k].append(r['value'])
  if k.endswith(('.ready','.click-after','.enabled','.final','.revalidate','.ok','.persist','.healthy','.driver-error')):print(k,r['value'])
 for k,v in h.items():
  for r in [v[0],v[-1]]:print(k,r['ms'],r['body'],simple(r['trial'])[:320],r['tab'].get('hit')if r.get('tab')else 'no-tab')
 print('rpc',Counter((r.get('method'),r.get('rc'),r.get('last'))for r in lines(b/'replies7.jsonl')if r.get('method')!='status'))

