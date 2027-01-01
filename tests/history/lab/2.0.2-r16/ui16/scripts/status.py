if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json
base=P('output/playwright')
def records(name,fw):
    d=base/name/fw/'ui.jsonl'
    return [json.loads(l)for l in d.read_text().splitlines()]
def layouts(name,fw):
    return {x['id'][9:]:x['value'] for x in records(name,fw)if x['id'].startswith('geometry.')}
import hashlib,collections,csv
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
table=[['firmware','sample','oldTotal','newTotal','delta','oldStatus','newStatus','items','columns','overflow','clipped']]
def original(fw,kind):
 import re
 table=next(json.loads(line)['value']for line in P('checks/ref',fw,'ui.jsonl').read_text().splitlines()if json.loads(line)['id']=='theme')
 bg,fg,grad=table[kind][:3]
 if grad!='none':
  assert fw=='ow24'
  bg=re.search(r'rgb[(][^)]+[)]',grad).group()
 return bg,fg
def check_status(v):
 s=v['panel']; h=v['title']
 assert h['style'][:3]==s['style'][:3]==['none']*3
 assert s['style'][4:]==['1px']*4 and s['edge']==s['right'],(s['style'],s['edge'],s['right'])
 assert h['rect'][1]+h['rect'][3]<=s['rect'][1]+.05
 bg,color=original(fw,v['state'].split()[-1])
 assert s['bg']==bg,(fw,v['state'],s['bg'],bg)
 assert s['color']==v['heading']['color']==color,(s['color'],v['heading']['color'])
 assert len(v['fields'])==len(v['labels']) and all(a[6]==color for m in v['fields'] for a in m)
 assert v['cols']==1 and v['rules']==['1px']*len(v['rows'])
 assert all(r[1]+r[3]<=p[1]+.05 for r,p in zip(v['rows'],v['rows'][1:]))
def steady(a,b):
 return len(a)==len(b)==7 and all(abs(x-y)<=.2 for m,n in zip(a,b)for x,y in zip(m,n))
for fw in ['is24','ow24']:
 old=layouts('r15',fw);cur=layouts('pilot',fw)
 assert len(old)==len(cur)==28 and old.keys()==cur.keys(),fw
 for group,version in [('r15','r15'),('pilot','r16')]:
  meta=[q['value'] for q in records(group,fw) if q['id']=='meta']
  assert len(meta)==6 and all(x[3]==f'2.0.2 ({version})' for x in meta)
  assert any(x[2]>0 for x in meta) and any(x[2]==0 for x in meta)
 for k,v in cur.items():
  prev=old[k]
  assert int(k.split('-')[1])==v['screen'][0]
  assert v['lang']==prev['lang'] and v['labels']==prev['labels'] and len(v['labels'])==13,(fw,k,'labels')
  assert v['content']==prev['content'],(fw,k,'values')
  assert v['state']==prev['state'] and v['state'].endswith('notice')
  check_status(v)
  # Screenshot framing allows room for the Bootstrap fixed header. Compare all coordinates relative to the title.
  for doc in (v,prev):
   top=doc['title']['rect'][1]
   for rect in [doc[x]['rect'] for x in ['title','panel','heading']]+doc['rows']:rect[1]=round(rect[1]-top,2)
  assert v['title']==prev['title'] and v['rows']==prev['rows'] and v['rules']==prev['rules'],(fw,k,'title or rows')
  assert prev['panel']['bg']=='rgb(13, 70, 161)' and prev['panel']['color']=='rgb(255, 255, 255)'
  for part in ['panel','heading']:
   for prop in ['rect','style','font','wrap']:
    assert v[part][prop]==prev[part][prop],(fw,k,part,prop)
  assert len(prev['fields'])==len(v['fields']) and all(a[:6]==b[:6] for m,n in zip(v['fields'],prev['fields']) for a,b in zip(m,n)),(fw,k,'field metrics')
  assert v['overflow']==0 and not v['bad'],(fw,k,v['bad'])
  assert v['total']==prev['total'],(fw,k,prev['total'],v['total'])
  assert v['cols']==1
  assert steady(prev['tools'],v['tools']) and steady(prev['tabs'],v['tabs']),(fw,k,'other controls')
  if k in ['zh-390','zh-1440','zh-320']:print(fw,k,prev['total'],'->',v['total'],'px')
  table.append([fw,k,prev['total'],v['total'],prev['total']-v['total'],prev['panel']['rect'][3],v['panel']['rect'][3],len(v['labels']),v['cols'],v['overflow'],len(v['bad'])])
 print(fw,'all',len(cur),'views retained layout and used original LuCI theme colors. Tabs and tools unchanged.')
with open('checks/布局对照.tsv','w') as f:csv.writer(f,delimiter='\t',lineterminator='\n').writerows(table)
assert len([x for x in base.glob('*/*/ui.jsonl')if x.parent.parent.name in ('r15','pilot','timing')])==6
for log in sorted(base.glob('*/*/ui.jsonl')):
 fw=log.parent.name;group=log.parent.parent.name
 if group not in ('r15','pilot','timing'):continue
 ev=records(group,fw)
 runs=P('checks/guest')/group/fw
 data=json.loads((runs/'case.json').read_text())
 if fw=='is24' and group=='timing':
  steps={q[0]:q[-1]for q in [json.loads(k)for k in (runs/'steps.jsonl').read_text().splitlines()]}
  assert steps['timing-tail.txt']==0 and steps['active-tail.txt']==1 and data['result']=='incomplete'
 else:assert data['result']=='executed' and data.get('verified'),runs
 assert any(q['id']=='complete' and q['value'] is True for q in ev)
 assert (runs/'after.txt').read_text().splitlines()[0]==(runs/'install.txt').read_text().splitlines()[-1]
 if group=='pilot':
  assert (runs/'previous.txt').read_text().splitlines()[-1]==(runs/'install.txt').read_text().splitlines()[-1]
  assert 'from 2.0.2-15 to 2.0.2-16' in (runs/'install.txt').read_text()
 for i,q in enumerate(ev):
  if q['id'] in ['http','js-error'] and q['detail']=='/cgi-bin/luci/':
   if q['value']==403 and ev[i+1]['id'].startswith(('land-','js-error')):continue
   if fw=='ow24' and 'uci/get failed with error -32002' in str(q['value']) and ev[i+1]['id'].startswith('land-'):continue
  assert q['id'] not in ('http','js-error','layout-failed') and not q['id'].startswith('error.') and q.get('result')!='review',(fw,group,q)
 if group=='timing':
  assert len([q for q in ev if q['id']=='layout'])==1
  ex=layouts(group,fw);assert len(ex)==9
  for name,d in ex.items():
   typ=name.split('-')[1]
   assert d['state'].endswith({'blocked':'warning','fault':'danger','normal':'notice'}[typ])
   check_status(d)
   assert not d['bad'] and d['overflow']==0
   if typ=='blocked':assert len(d['labels'])>=16
  msg=[q['value'] for q in ev if q['id'].startswith('plain.')]
  assert len(msg)==2 and all(r[0].endswith('danger') and r[1]==0 and r[3:6]==['1px','none','none'] and tuple(r[8:10])==original(fw,'danger') for r in msg)
  print(fw,'warning, fault, plain error and return to normal passed. Native layout passed.')
 print(group,fw,len(list(log.parent.glob('*.png'))),'PNGs verified')

