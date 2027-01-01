if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import defaultdict,Counter
import json,sys,os
base=P('output/playwright')
scan=['extra','forms','langs','timing'] if len(sys.argv)==1 else sys.argv[1:]
allrows=[];warnings=[];meta=[]
def readrows(fn):
 return [json.loads(l) for l in fn.read_text().splitlines() if l.strip()]
for suite in scan:
 for d in sorted((base/suite).glob('*')):
  if suite=='forms' and d.name=='is24':continue
  print(suite,str(d.name),len(list(d.glob('*.png'))))
  for e in readrows(d/'ui.jsonl'):
   if e['id'].startswith(('error.','exception','meta','issues','complete')) or e.get('result')=='review':
    print(e['id'],str(e['value'])[:125])
  if not (d/'geometry.jsonl').exists():continue
  for f in readrows(d/'geometry.jsonl'):
   tag=f['id'];width=f['screen'][0];page=f['active']
   key=[suite,d.name,tag,width,page]
   meta.append(key+[f['lang'],f['over'],len(f['fields']),f['tab'][0],f['tab'][1],f['tab'][2]])
   def warn(kind,name,value):
    warnings.append(key+[kind,name,str(value)])
   if f['over']>1:warn('overflow',page,f['over'])
   for text,box,sw,sh in f['cut']:warn('cut',text,str([box,sw,sh]))
   for row in f['fields']:
    for c in row['cs']:
     label=row['l'];x,y,w,h,r,b=c['b'];cx=x+w/2;cy=y+h/2
     delta=''
     name=row['name'];txt=c['t']
     if c.get('type')=='checkbox' and label and label[1][0]+label[1][2]<=x+1:
      lx,ly,lw,lh,lr,lb=label[1];delta=round(cy-ly-lh/2,1)
      if abs(delta)>3 and lh<55:warn('check-label',name,delta)
     if c['tag']=='SELECT' and c['textWidth']>w-13:warn('option',name,str([txt,c['textWidth'],w]))
     if c['tag'] in ('BUTTON','A','SUMMARY') or 'cbi-button' in c['cls']:
      if max(c['ov'])>1:warn('ctrl',name,str([txt,c['ov']]))
     if (x < -1 or r>width+1) and not 'cbi-tab' in c['cls']:warn('off-page',name,c['b'])
     allrows.append(key+[name,c['tag'],c.get('type') or '',c['cls'],x,y,w,h,delta,c['disabled'],txt.replace('\t',' '),str(c['ov'])])
def write(fn,cols,data):
 P('checks/'+fn+'.tsv').write_text('\t'.join(cols.split())+'\n'+''.join('\t'.join(map(str,a))+'\n' for a in data))
header='suite theme capture width page '
write('metrics',header+'key tag type class left top w h delta disabled text overflow',allrows)
write('views',header+'language overflow groups tabVisible tabTotal tabOverflow',meta)
write('candidates',header+'reason name observed',warnings)
print('screens',len(meta),'controls',len(allrows),'flags',Counter(r[5] for r in warnings))
for n,v in Counter((r[1],r[5],r[6]) for r in warnings).most_common(22):print(n,v)
