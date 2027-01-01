if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,os,re,json
for p in P('staging').glob('*/browser/out.raw'):
 if not list(P('runs').glob('*-ui-grid-'+p.parents[1].name)):continue
 with p.open('rb') as f:
  data=b'';ix=0
  while ix<p.stat().st_size:
   try:left=f.seek(ix,os.SEEK_DATA);ix=f.seek(left,os.SEEK_HOLE)
   except:break
   f.seek(left); data+=f.read(ix-left)
  log=re.findall(rb'step (?:geometry[^ ]+|action.lang[^ ]+) [0-9:T.-]+Z',data)
  print(p,round(len(data)/2**20,1),len(log),sorted(log,key=lambda m:m[-24:])[-2:])
  extracts=re.findall(rb'\{"t":"2026-[^\n]{1,40500}\}\n',data)
  rows=[]
  for l in extracts:
   try:rows.append(json.loads(l))
   except:pass
  print(len(rows),'partial; unverified',[(r['id'],str(r.get('detail'))[:45])for r in rows if r.get('result')=='review'][:5])
  for r in rows:
   if r['id'] in ['geometry.zh-320-scope','geometry.fa-320-scope','geometry.ru-320-connection-web','geometry.zh-320-general','geometry.zh-320-wizard','geometry.zh-320-connection-web','geometry.zh-360-scope','geometry.zh-768-general','geometry.zh-1440-general','dns.removed0','dns.removed1','dns.removed2','language.fa-IR','language.ru-RU','runtime']:
    v=r['value']
    if not r['id'].startswith('geometry.'): print(r['id'],str(v)[:190]);continue
    print(r['id'],v['lang'],v['dir'],v['active'] if 'active'in v else '',v['doc'],v['maxX'],len(v['controls']),[(x['key'] if 'key' in x else x['id'][:12],x['r'][:2],x['hits']) for x in v['controls'] if x['hits']!='11111'][:5])
