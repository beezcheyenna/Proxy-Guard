if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv
out=[]
for r in json.loads(P('flows/index.json').read_text()):
 if r['id']!='flows-06':continue
 file=P('runs')/r['case']/'browser/evidence/ui.jsonl'
 if not file.is_file():continue
 rows=[json.loads(l) for l in file.read_text().splitlines()]
 lookup={x['id']:x['value']for x in rows}
 for entry in rows:
  if entry['id'].startswith('edge.') and not entry['id'].startswith('edge.bounds.'):
   _,key,point=entry['id'].split('.')
   data=lookup['edge.bounds.'+key]
   out.append([key,point,entry['detail']['xy'],data['li']['y'],data['li']['y']+data['li']['h'],data['anchor']['y'],data['anchor']['y']+data['anchor']['h'],entry['detail']['prior'],entry['value'],key+'-'+point+'-after.png'])
with P('flows/分行标签点击.tsv').open('w') as f:
 w=csv.writer(f,delimiter='\t');w.writerow(['目标','位置','坐标','可见项上','可见项下','锚点上','锚点下','先前','实测','点击后截图']);w.writerows(out)
