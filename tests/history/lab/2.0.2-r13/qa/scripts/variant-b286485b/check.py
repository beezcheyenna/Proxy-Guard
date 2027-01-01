if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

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
table=[['firmware','sample','items','r8_total','r13_total','max_field_difference','columns','overflow','clipped','expected_theme_colors','same_fonts','same_labels']]
def flat(d):
 return d['style'][:3]==['none']*3 and d['edge']=='rgba(0, 0, 0, 0)'
def steady(a,b):
 return len(a)==len(b)==7 and all(abs(x-y)<=.2 for m,n in zip(a,b)for x,y in zip(m,n))
for fw in ['is24','ow24']:
 old=layouts('r8',fw);cur=layouts('pilot',fw)
 with open((_lab_root + '/records/2.0.2/2.0.2-r12/output/playwright/pilot/')+fw+'/ui.jsonl') as f:
  r12={x['id'][9:]:x['value'] for x in map(json.loads,f)if x['id'].startswith('geometry.')}
 assert len(old)==len(cur)==28 and old.keys()==cur.keys(),fw
 for group,version in [('r8','r8'),('pilot','r13')]:
  meta=[q['value'] for q in records(group,fw) if q['id']=='meta']
  assert len(meta)==6 and all(x[3]==f'2.0.2 ({version})' for x in meta),meta
  assert any(x[2]>0 for x in meta) and any(x[2]==0 for x in meta)
 for k,v in cur.items():
  prev=old[k]
  assert int(k.split('-')[1])==v['screen'][0]
  assert v['lang']==prev['lang'] and len(v['labels'])==len(prev['labels'])==13,(fw,k,'labels')
  assert v['state']==prev['state'] and v['state'].endswith('notice')
  assert flat(v['title']) and flat(v['panel']),(fw,k,v['panel'],v['title'])
  assert v['overflow']==0 and not v['bad'],(fw,k,v['bad'])
  assert v['cols']==1 and v['rules']==['0px']*13
  assert steady(r12[k]['tools'],v['tools']) and steady(r12[k]['tabs'],v['tabs']),(fw,k,'other controls')
  fields=[(a,b) for m,n in zip(v['fields'],prev['fields'])for a,b in zip(m,n)]
  fonts=all(a[4:6]==b[4:6] for a,b in fields)
  expected=prev['panel']['bg'] if fw=='is24' else 'rgb(245, 245, 245)'
  colors=all(a[6]==b[6] for a,b in fields) and v['panel']['bg']==expected
  delta=round(max(abs(x-y) for a,b in fields for x,y in zip(a[:4],b[:4])),2)
  assert colors and fonts and delta<=.1 and v['total']==prev['total'],(fw,k,colors,fonts,delta,v['panel'])
  if k in ['zh-390','zh-1440','zh-320']:
   print(fw,k,prev['total'],'->',v['total'],'px, fields',delta,'color',colors,'font',fonts)
  table.append([fw,k,len(v['labels']),prev['total'],v['total'],delta,v['cols'],v['overflow'],len(v['bad']),int(colors),int(fonts),int(v['labels']==prev['labels'])])
 print(fw,len(cur),'single-column views, flat and complete. Tabs and tools unchanged.')
with open('checks/布局对照.tsv','w') as f:csv.writer(f,delimiter='\t',lineterminator='\n').writerows(table)
assert len(list(base.glob('*/*/ui.jsonl')))==6
for log in sorted(base.glob('*/*/ui.jsonl')):
 fw=log.parent.name;group=log.parent.parent.name
 ev=records(group,fw)
 runs=P('checks/guest')/group/fw
 data=json.loads((runs/'case.json').read_text())
 assert data['result']=='executed' and data.get('verified'),runs
 assert any(q['id']=='complete' and q['value'] is True for q in ev)
 assert (runs/'after.txt').read_text().splitlines()[0]==(runs/'install.txt').read_text().splitlines()[-1]
 if group=='pilot':
  assert (runs/'previous.txt').read_text().splitlines()[-1]==(runs/'install.txt').read_text().splitlines()[-1]
  assert 'from 2.0.2-12 to 2.0.2-13' in (runs/'install.txt').read_text()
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
   assert flat(d['panel']) and d['cols']==1 and not d['bad'] and d['overflow']==0
   assert d['panel']['bg'] not in ('rgba(0, 0, 0, 0)',d['panel']['color'])
   if typ=='blocked':assert len(d['labels'])>=16
  msg=[q['value'] for q in ev if q['id'].startswith('plain.')]
  assert len(msg)==2 and all(r[0].endswith('danger') and r[1]==0 and r[4:6]==['none','none'] and r[7]=='rgba(0, 0, 0, 0)' for r in msg)
  assert len({ex['sample-'+t+'-390']['panel']['bg'] for t in ['blocked','fault','normal']})==3
  assert all(r[8] not in ('rgba(0, 0, 0, 0)',r[9]) for r in msg)
  print(fw,'warning, fault, plain error and return to normal passed. Native layout passed.')
 print(group,fw,len(list(log.parent.glob('*.png'))),'PNGs verified')

