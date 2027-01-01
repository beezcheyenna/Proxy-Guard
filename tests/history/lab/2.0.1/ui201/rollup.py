if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import collections,csv,json,re
from pathlib import Path as P
a=P('analysis')
def rows(name):
 with (a/name).open(encoding='utf-8-sig')as f:
  return list(csv.DictReader(f,delimiter='\t'if name.endswith('tsv')else','))
g=rows('UI实测矩阵.csv')
C=collections.Counter
out={}
def brief(name,table):
 out[name]=dict(table)
 print(name,table)
assert len(g)==1230
brief('frames',C(r['系统']for r in g))
brief('themes',C(r['主题']for r in g))
brief('widths',C(r['视口宽']for r in g))
brief('pages',C(r['页面']for r in g))
brief('metrics',{k:sum(int(r[k])for r in g)for k in '控件采样数 页面按钮数'.split()})
brief('geometry',{k:max(abs(float(r[k]))for r in g if r[k])for k in '横滚右 横滚左 中心未命中 滚动后中心仍未命中 仅边缘未命中 同排顶部差 同排底边差 工具区水平越界数 按钮重叠数 动态加号顶部差 动态加号高度差 加号边缘未命中数'.split()})
brief('menu',C(r['一致']for r in rows('标签与操作项.tsv')))
brief('scripts',C(r['吻合']for r in rows('脚本响应.tsv')))
brief('boundary',C(r['组']+' '+r['类型']for r in rows('控件边界.tsv')))
brief('flags',C(r['组']+' '+r['实际点击']for r in rows('实点标题.tsv')))
brief('options',C(r['选项'].split('.')[-1] for r in rows('依赖与选项.tsv')if r['可能截断']=='True'))
brief('switch',C(('config'if r['系统配置']!='auto'else'auto'if r['实际请求语言']!='未采'else'cycle')+' '+r['标签一致'] for r in rows('切换语言.tsv')))
brief('runs',C(r['来宾']+' '+r['结果'] for r in rows('安装明细.csv')))
rt=json.loads((a/'运行核验.json').read_text())
events=C();native=C();observed=C();login=C()
with (a/'登录提示.tsv').open('w',encoding='utf-8-sig')as dst:
 w=csv.writer(dst,delimiter='\t')
 w.writerow('组 时间 事件 内容 前一事件 后续首次落地'.split())
 for k,params in rt.items():
  file=P(params['folder'])/'browser/evidence/ui.jsonl'
  e=[json.loads(x)for x in file.read_text().splitlines()]
  for i,row in enumerate(e):
   ident=row['id']
   if ident in ('http','js-error','driver-error','observer-error'):
    v=str(row.get('value')).splitlines()[0]
    z=next((x['id'] for x in e[i+1:]if x['id'].startswith('land-')),'')
    prev=e[i-1]['id'] if i else ''
    w.writerow([k,row['t'],ident,v,prev,z])
    events[ident+' '+v]+=1
    login[ident+' '+prev+' '+str(bool(z))]+=1
   if not k.startswith('pkg-grid-'):continue
   if ident.startswith('native.'):
    assert row['value']['focus']['visible'] and row['value']['layout']['aligned']
    native[row['value']['focus']['target']]+=1
   if ident.startswith(('notice-','add.','remove.','range.','active.','direction.','version.','served.')):
    observed[re.split('[.-]',ident)[0]+' '+row['result']]+=1
brief('errors',events);brief('sequence',login);brief('native',native);brief('observed',observed)
brief('accessibility',{k:d['unnamed']for k,d in rt.items()if 'unnamed'in d})
brief('strip',{k:[d['strip'],d['clip']]for k,d in rt.items()if 'strip'in d})
(a/'总计.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n')
