if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,collections,itertools,sys
root=P('output/extra')
def records(f): return [json.loads(s) for s in f.read_text().splitlines() if s.strip()]
def checkcontrast(colors):
 def lum(color):
  a=[float(x.strip())/255 for x in color.split('(')[1].split(')')[0].split(',')]
  return sum(q*(v/12.92 if v<=.04045 else ((v+.055)/1.055)**2.4) for q,v in zip([.2126,.7152,.0722],a))
 a,b=sorted(map(lum,colors));return round((b+.05)/(a+.05),2)
def dist(l):return round(max(l)-min(l),2) if l else 0
results=[];issues=[];warnings=[]
for d in sorted(root.glob('*/*')):
 if d.parent.name=='baseline' or not (d/'ui.jsonl').exists(): continue
 suite,fw=d.parent.name,d.name
 if len(sys.argv)>1 and suite not in sys.argv[1:]:continue
 logs=records(d/'ui.jsonl')
 print(suite,fw,len(list(d.glob('*.png'))),'png',len(logs),'events')
 if not any(e['id']=='complete' and e['value'] for e in logs):issues.append((suite,fw,'driver incomplete'))
 for e in logs:
  tag,v=e['id'],e.get('value')
  if tag.startswith(('error.','driver-error','exception','miss.','miss-')) or e.get('result')=='review':issues.append((suite,fw,tag,str(v)[:180]))
  if tag=='js-error' and 'proxy-guard' in e.get('detail',''):issues.append((suite,fw,tag,str(v)[:110]))
  if tag.endswith('-opened'):
   print(fw,tag,str(v)[:160])
   if not v['clear'] or v['overflow']>0 or not v['msg'][2]:issues.append((suite,fw,tag,v))
  if tag.startswith(('api-row','service-','native-layout','credential-ready','reloaded-')):print(tag,str(v)[:190])
 if suite not in ('forms','timing','langs'):continue
 for f in records(d/'geometry.jsonl'):
  tag=f['id'];name=suite+'/'+fw+'/'+tag
  ui=f['ui'];t=ui['tools'];heights=[q[0][3] for q in t]
  if f['over'] or f['cut']:issues.append((name,'page',f['over'],str(f['cut'])[:160]))
  if len(t)!=7 or dist(heights)>1 or any(q[1]>1 or q[2]>1 for q in t):issues.append((name,'tools',str(t)[:180]))
  if len(ui['tabs'])!=7 or f['tab'][0]<f['tab'][1] or any(k[0]<-1 or k[4]>f['screen'][0]+1 for k in ui['tabs']):issues.append((name,'tabs',f['tab']))
  flagdist=[];oneLine=[]
  for el in ui['flags']:
   if len(el)<3:issues.append((name,'missing checkbox',el[0]));continue
   key,l,c=el[:3];delta=round(c[1]+c[3]/2-l[1]-l[3]/2,1)
   if l[3]<=25:
    oneLine.append(abs(delta))
    if abs(delta)>1.5:issues.append((name,'single-line checkbox',key,delta))
   if f['screen'][0]<=760:
    flagdist.append(abs(delta))
    if abs(delta)>1.5 or (len(el)>3 and el[3][1]<max(c[5],l[5])-1):issues.append((name,'flag',key,delta))
  boxes=[]
  for group in f['fields']:
   if group['name'].startswith('_api_advanced') or ' ' in group['name']:continue
   for c in group['cs']:
    if max(c['ov'])>1:issues.append((name,'control clipping',group['name'],c['cls'],c['ov']))
    if c['tag']=='INPUT' and c.get('type')=='text' and group['name'] not in ('targets','sources4','sources6','local4','local6','dns_ports','interfaces','proxy_ports') or c['tag']=='SELECT' or c['cls'].split(' ')[0]=='item' or (c['cls'].startswith('cbi-dropdown') and group['name']=='schedule_weekdays'):
     boxes.append((group['name'],c['b']))
  widths=[r[2] for k,r in boxes]
  ends=[r[4] for k,r in boxes]
  if dist(widths)>1 or dist(ends)>1:issues.append((name,'widths/ends',[(k,r[2],r[4]) for k,r in boxes]))
  for k,r in boxes:
   if abs(r[3]-42)>1 and not(k in ('schedule_weekdays','targets') and r[3]>42):warnings.append((name,k,'height',r[3]))
  if f['screen'][0]==1440 and widths and abs(widths[0]-340)>1:issues.append((name,'desktop width',widths[0]))
  ratio=checkcontrast(ui['status'])
  if ratio<4.5:issues.append((name,'contrast',ratio))
  results.append([suite,fw,tag,f['screen'][0],f['over'],len(ui['tabs']),f['tab'][1]-f['tab'][0],len(t),dist(heights),len(boxes),widths[0] if widths else '',dist(widths),dist(ends),max(flagdist,default=''),ratio,max(oneLine,default='')])
head='suite system view width overflow tabs tabOverflow buttons buttonHeightDelta controls commonWidth widthDelta edgeDelta mobileCheckboxDelta statusContrast singleLineDelta'
P('checks/extra-layout.tsv').write_text('\t'.join(head.split())+'\n'+''.join('\t'.join(map(str,r))+'\n' for r in results))
print('views',len(results),'flags',len(issues),'warnings',len(warnings),'by type',collections.Counter(str(a[1]) for a in issues))
for i in (issues+warnings)[:22]:print(str(i)[:230])
P('checks/extra-flags.json').write_text(json.dumps(dict(issues=issues,warnings=warnings),indent=1,ensure_ascii=False))
