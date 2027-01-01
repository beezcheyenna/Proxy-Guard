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
table=[['system','sample','tabWidth','contentWidth','overflowX','toolRows','sameLayout','pageOverflow','clippedButtons']]
for fw in ['is24','ow24']:
 old=layouts('r8',fw);cur=layouts('pilot',fw)
 assert len(old)==len(cur)==18 and old==cur,fw
 assert all('2.0.2 (r11)'==x['value'][3] for x in records('pilot',fw)if x['id']=='meta')
 assert all('2.0.2 (r8)'==x['value'][3] for x in records('r8',fw)if x['id']=='meta')
 reaches=[x for x in records('pilot',fw)if x['id'].startswith('reach.')]
 assert len(reaches)==24 and all(x['value']is True for x in reaches)
 for k,v in cur.items():
  assert int(k.split('-')[1])==v['screen']
  assert v['page']==0 and len(v['tools'])==len(v['tabs'])==len(v['links'])==7
  assert all(v['bg'][i]=='rgb(240, 240, 240)'for i in range(7))
  clipped=[x[-2:] for x in v['tools'] if max(x[-2:])>1]
  assert not clipped
  rows=list(collections.Counter(x[1] for x in v['tools']).values())
  if k=='zh-1440':assert rows==[7]
  if k=='zh-390':assert rows==[3,3,1]
  for area in ['r8','pilot']:
   for part in ['tabs','tools']:
    assert (base/area/fw/(k+'-'+part+'.png')).read_bytes().startswith(b'\x89PNG')
  table.append([fw,k,*v['menu'][:2],v['menu'][4],'+'.join(map(str,rows)),int(old[k]==v),v['page'],len(clipped)])
 print(fw,len(cur),'matching views,',len(reaches),'successful tab actions')
with open('checks/布局对照.tsv','w') as f:csv.writer(f,delimiter='\t',lineterminator='\n').writerows(table)
assert len(list(base.glob('*/*/ui.jsonl')))==8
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
  assert 'from 2.0.2-10 to 2.0.2-11' in (runs/'install.txt').read_text()
 for i,q in enumerate(ev):
  if q['id'] in ['http','js-error'] and q['detail']=='/cgi-bin/luci/':
   if q['value']==403 and ev[i+1]['id'].startswith(('land-','js-error')):continue
   if fw=='ow24' and 'uci/get failed with error -32002' in str(q['value']) and ev[i+1]['id'].startswith('land-'):continue
  assert q['id'] not in ('http','js-error','layout-failed') and not q['id'].startswith('error.') and q.get('result')!='review',(fw,group,q)
 if group=='langs':
  info={e['id']:e['value'] for e in ev}
  assert info['indicator']=='1' and info['error-cleared']==None
  if fw=='is24':assert info['touch.api'] and info['touch.general']
 if group=='dialogs':
  assert [q for q in ev if q['id']=='layout']
  assert [q['value']for q in ev if q['id']=='issues']==[[]]
  for w in [1440,390]:
   for key in ['open-wizard','open-raw','previous','defaults','preflight','proxy','report']:
    assert any(x['id']==f'pass.{w}-{key}' for x in ev)
 print(group,fw,len(list(log.parent.glob('*.png'))),'PNGs',sum(q['id'].startswith('pass.')for q in ev),'steps')

