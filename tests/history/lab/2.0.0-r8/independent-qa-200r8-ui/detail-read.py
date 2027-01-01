if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,json
for suffix in sys.argv[1:]:
 p=next(P('runs').glob('*'+suffix+'/browser/evidence/ui.jsonl'))
 rows=list(map(json.loads,p.open()))
 for row in rows:
  k=row['id'];v=row['value']
  if k.startswith('geometry.zoom'):print(k,v['viewport'],v['dpr'],v['doc'],v['maxX'],[(b['text'][:12],b['hits'])for b in v['controls'] if ('button'in b['id']or b['tag']=='BUTTON')and b['hits']!='11111' and abs(b['r'][0])<1500 and (not b.get('key') or b.get('key')in ('targets','dns_ports'))][:3])
  if k.startswith('geometry.dialog'):print(k,v['doc'],[(x['text'][:15],x['r'],x['hits'],x['delta']) for x in v['controls'] if x['tag']=='BUTTON'])
  if k.startswith('banner-ru-320.') or k in ['banner-ru-360.web','banner-ru-1440.web','banner-fa-320.web']:print(k,v['dx'],v['indicators'][-1:],v['links'][:1]if k.endswith('web')else '')
  if k.startswith('keys.keys'):print(k,len(v),len([a for a in v if not a['hit']]),v[:1])
  if k.startswith(('action.','offtab.','raw.extra','raw.malformed','raw.restored'))or k.endswith(('.disabled','.download')) or row.get('result')=='review':print(k,str(v)[:190],str(row.get('detail'))[:90])
