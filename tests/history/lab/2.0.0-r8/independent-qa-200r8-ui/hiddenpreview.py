if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,os,json
for t in sys.argv[1:]:
 p=P('staging')/t/'browser/out.raw'
 if p.exists():
  with p.open('rb') as f:
   data=[];ix=0
   while ix<p.stat().st_size:
    try:left=f.seek(ix,os.SEEK_DATA);ix=f.seek(left,os.SEEK_HOLE)
    except:break
    f.seek(left);data.append(f.read(ix-left))
   lines=b''.join(data).split(b'\n')
 else:lines=next(P('runs').glob('*'+t+'/browser/evidence/ui.jsonl')).read_bytes().splitlines()
 rows=[]
 for l in lines:
  if b'{"t":"2026-'not in l:continue
  try:rows.append(json.loads(l[l.find(b'{"t":"2026-'):]))
  except:pass
 for r in sorted(rows,key=lambda z:z['t']):
  i,v=r['id'],r['value']
  if i.startswith('keys.'): print(i,len(v),[(x.get('tab'),x.get('active'),x.get('height'),x.get('hit'))for x in v[:2]])
  if i.startswith('banner-')and '.web'in i:print(i,v['doc'],v['indicators'][-1:] if v['indicators']else None)
  if i.startswith(("hidden-","tested.",'offtab','zoom.','action.','phase.error','feedback.','reset.','save.','raw.download','pinch','plus.works','delete.works')) or r.get('result')=='review': print(i,str(v)[:160],str(r.get('detail'))[:175])
