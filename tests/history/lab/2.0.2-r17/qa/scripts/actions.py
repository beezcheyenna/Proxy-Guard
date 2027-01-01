if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,sys,json
def rows(p):return [json.loads(s) for s in p.read_text().splitlines() if s]
def output(k,data):
 with P('checks',k+'.tsv').open('w')as f:csv.writer(f,delimiter='\t',lineterminator='\n').writerows(data)
def records(fw,group):
 return {a['id']:a.get('value') for a in rows(P('checks/interim',fw,group,'ui.jsonl')if '--early' in sys.argv else P('output/playwright',group,fw,'ui.jsonl'))}
menus=[['固件','状态','菜单项','选中','焦点','悬停','底色','字色','对比度','水平溢出']]
roll=[['构建','固件','次数','点击至观测提示 ms','点击至弹窗关闭 ms','提示实际出现','服务恢复','刷新后恢复']]
for fw in ['ow24','is24']:
 if '--early' in sys.argv and not P('checks/interim',fw,'menu/ui.jsonl').exists():continue
 data=records(fw,'menu')
 for k in [390,1440]:assert data['labels.'+str(k)]==['保存并应用','强制应用']
 for key in ('open','keyboard-only-next','keyboard-only-first','hover-selected','hover-other','keyboard-selected','keyboard-other','touch'):
  current=data['menu-color.'+key]
  assert len(current)==2
  for label,a in zip(data['labels.390'],current):
   menus.append([fw,key,label,a['selected'],a['focus'],a['hover'],a['bg'],a['fg'],a['contrast'],a['clip']])
   assert a['contrast']>=4.5 and a['flat'] and a['clip']<=1,(fw,key,label,a)
  assert current[0]['selected'] and not current[1]['selected']
  if key.startswith(('hover','keyboard')):
   target=current[1 if key.endswith(('other','next')) else 0]
   assert (target['focus'] if key.startswith('keyboard') else target['hover']),(fw,key,target)
 print(fw,'min contrast',min(x[-2] for x in menus[1:] if x[0]==fw))
 if '--early' in sys.argv:continue
 for build,root in [('首轮',P('pass1')),('复测',P('.'))]:
  events=rows(root/'output/playwright/touch'/fw/'ui.jsonl')
  d={e['id']:e['value']for e in events}
  service=[x['value']for x in events if x['id']=='service-restored']
  reread=[x['value']for x in events if x['id']=='reloaded-restored']
  for i in [1,2]:
   state=d['revert-result-'+str(i)]
   label=d['revert-label-'+str(i)]
   assert label and state['visible'] and not state['timeout'] and not state['closed']
   assert service[i-1]=={'enabled':True,'mode':'monitor','api':True} and reread[i-1]==[True,'monitor',True]
   roll.append([build,fw,i,state['elapsed'],d['revert-ms-'+str(i)],label,service[i-1]['mode'],reread[i-1][1]])
output('保存菜单',menus)
if '--early' not in sys.argv:
 assert len(menus)==33 and len(roll)==9
 output('回退复测',roll)
 print('Restored',len(roll)-1,'messages and verified results')
