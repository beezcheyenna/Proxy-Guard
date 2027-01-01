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
import csv,json,collections,hashlib
old=P((_lab_root + '/records/2.0.0/r9/package-checks/2.0.0-r9'))
def rows(root,n):
 return list(csv.DictReader(open(root/'analysis'/(n+'.csv'),encoding='utf-8-sig')))
def index(r):
 return r['系统'],r['语言'],r['视口宽'],r['页面']
def get(root):
 m=rows(root,'UI实测矩阵')
 data={index(r):r for r in m}
 assert len(data)==len(m)==1230
 return data
a,b=get(old),get(P('.'))
assert a.keys()==b.keys()
tools=collections.defaultdict(list)
for r in rows(P('.'),'按钮测量'):
 if r['控件组']=='pg-tools-row':
  tools[(r['系统'],r['截图'])].append(r)
stats=collections.Counter()
with open('工具栏逐页对照.csv','w',encoding='utf-8-sig',newline='')as f:
 w=csv.writer(f)
 w.writerow('系统 语言 宽度 页面 主题 r9横向越界数 r10横向越界数 r10各行按钮数 r10文字溢出数 r10未完全命中数 r10截图'.split())
 for k,r in sorted(b.items()):
  if k[-1]=='wizard':continue
  last=a[k]
  assert r['主题']==last['主题']
  buttons=tools[k[0],r['截图']]
  assert len(buttons)==7
  counts=collections.Counter(t['y']for t in buttons)
  layout='+'.join(map(str,counts.values()))
  text=sum(int(t['宽溢出'])>0 or int(t['高溢出'])>0 for t in buttons)
  misses=sum(t['中左右上下命中']!='11111'for t in buttons)
  before,after=[int(obj['工具区水平越界数'])for obj in [last,r]]
  w.writerow([*k,r['主题'],before,after,layout,text,misses,P(r['证据目录'])/r['截图']])
  stats.update({'pages':1,'buttons':len(buttons),'old':before,'new':after,'overflow':text,'miss':misses})
  assert not any((after,text,misses,int(r['按钮重叠数']),float(r['同排顶部差']),float(r['同排底边差'])))
print(stats)
assert stats['pages']==1200 and stats['buttons']==8400 and stats['old']==100
source=P('scripts/grid/ui/layout.js').read_bytes()
assert source==b'module.exports='+P((_lab_root + '/sources/2.0.0/src/tests/native_browser_layout.js')).read_bytes()
sig=hashlib.sha256(source).hexdigest()
activity=[]
for f in sorted(P('runs').glob('*/case.json')):
 m=json.loads(f.read_text())
 if not (m['code'].startswith('pkg-grid') and m['result']=='executed'):continue
 assert m['kit']['ui/layout.js']==sig
 events=[json.loads(s)for s in (f.parent/'browser/evidence/ui.jsonl').read_text().splitlines()]
 names=[r['id'].split('.')[1]for r in events if r['id'].startswith('native.')]
 assert names==['zh','fa','ru','ja','en'] and not any(r.get('result')=='review'for r in events)
 activity.extend((m['fw'],lang)for lang in names)
assert len(set(activity))==len(activity)==30
print('11 widths per run',len(activity)*11,'toolbar buttons tested',len(activity)*11*7)

