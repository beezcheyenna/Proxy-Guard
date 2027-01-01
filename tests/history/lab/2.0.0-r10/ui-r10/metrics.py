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
import csv,json,hashlib,collections,html
prev=P((_lab_root + '/records/2.0.0/r9/package-checks/2.0.0-r9'))
def rows(p):
 with p.open(encoding='utf-8-sig')as f:return list(csv.DictReader(f))
def events(p):
 return [json.loads(s)for s in p.read_text().splitlines()]
a=P('analysis')
old=rows(prev/a/'UI实测矩阵.csv')
new=rows(a/'UI实测矩阵.csv')
mapping=lambda m:collections.Counter((x['系统'],x['语言'],x['视口宽'],x['高'],x['页面'])for x in m)
assert mapping(old)==mapping(new) and len(new)==1230
for m in (old,new):
 print('matrix',len(m),sum(int(x['页面按钮数'])for x in m),'scroll',sum(float(x['横滚右'])!=0 or float(x['横滚左'])!=0 for x in m),'edge miss',sum(int(x['仅边缘未命中'])for x in m),'center',sum(int(x['中心未命中'])for x in m),'off',sum(int(x['工具区水平越界数'])for x in m))
assert all(x['方向正确']==x['标签是否吻合']=='True'for x in new)
print('buttons',sum(int(x['页面按钮数'])for x in new),'controls',sum(int(x['控件采样数']) for x in new))
vals=rows(a/'工具栏对照.csv')
for fw in ('ow25','is24'):
 orig,now=[[x for x in vals if x['固件']==fw and x['版本']==v]for v in ('r9','r10')]
 assert len(orig)==len(now)==11
 print('toolbar',fw,'differences',[(x['宽度'],y['宽度'])for x,y in zip(orig,now)if list(x.values())[2:-2]!=list(y.values())[2:-2]],'clipped',[(x['宽度'],x['获焦后裁掉'],x['中心命中'])for x in now if float(x['获焦后裁掉'])>0])
for n in ['原生缩放','键盘与保存','整包安装','升级','多语言读回']:
 m=rows(a/(n+'.csv'));print(n,len(m))
 if n=='原生缩放':assert all(float(x['横滚'])==0 for x in m)
 if n=='整包安装':print(collections.Counter(x['安装方式']for x in m),collections.Counter(x['固件']for x in m))
m=rows(a/'浏览器观察.csv')
print('events',collections.Counter(x['事件'] for x in m))
print('js',collections.Counter((x['事件前一项'],x['下一项'].split('-')[0]) for x in m if x['事件']=='js-error'))
print('errors',[(x['组'],x['事件'])for x in m if x['事件']not in ['js-error','observer-error','http']])
print(json.loads(P('checks/shutdown.json').read_text())['roles'] if P('checks/shutdown.json').is_file()else'')
for p in sorted(P('runs').glob('*/case.json')):
 m=json.loads(p.read_text());r=p.parent
 if m['code'].startswith(('pkg-','upgrade-')) and m['result']=='executed':
  e=events(r/'browser/evidence/ui.jsonl')
  if m['code'].startswith('pkg-grid'): assert sum(x.get('result')=='match' for x in e)==800
  if m['code'].startswith('pkg-verify')or m['code'].startswith('upgrade'):
   d={x['id']:x.get('value')for x in e}
   assert d['public.reload']==['public',False,'1071'] and d['web.reload']==['web',False,'1071'] and d['invalid.mutations']==0 and d['invalid.feedback']
   if m['code'].startswith('upgrade'):assert d['invalid.requests']==0 and d['writes.seen']==2 and d['toolbar.diagnostic']==2 and d['toolbar.closed']==0 and d['mobile.removed']==['53']
