if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,csv,collections
from pathlib import Path as P
def read(n):
 return list(csv.DictReader((P('analysis')/n).open(encoding='utf-8-sig')))
B=collections.defaultdict(list)
for b in read('按钮测量.csv'):
 B[(b['系统'],b['截图'])].append([b[k]for k in '控件组 key 文字 宽 高 行高 中左右上下命中 再滚动后 Disabled'.split()])
data={}
for r in read('UI实测矩阵.csv'):
 fw,lang,w,page,shot=[r[k]for k in '系统 语言 视口宽 页面 截图'.split()]
 root=r['证据目录'];local=shot.replace('.png','-detail.png')
 pref=fw+'_'+lang+'_'+w+'_'+page
 data[pref]=[[r[k] for k in '固件 主题 语言方向 视口宽 高 页面 宽度实测 横滚右 横滚左 版本 同排顶部差 同排底边差 工具区横间隙最小 工具区纵间隙最小 按钮重叠数 证据目录 截图'.replace('语言方向','方向').split()],B[(fw,shot)],local if (P(root)/local).exists()else '']
assert len(data)==len(read('UI实测矩阵.csv'))
html=P('viewer.tpl').read_text().replace('/*DATA*/',json.dumps(data,ensure_ascii=False,separators=(',',':')).replace('</','<\\/'))
P('UI实测矩阵.html').write_text(html)
print(len(data),len(html))
