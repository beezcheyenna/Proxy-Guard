if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,collections,sys,hashlib,datetime,os
def read(p):
 with open(p,encoding='utf-8-sig') as f:return list(csv.DictReader(f))
def events(p):return [json.loads(s)for s in p.read_text().splitlines()]
data=read('analysis/UI实测矩阵.csv')
buttons=read('analysis/按钮测量.csv')
print('pages',len(data),'buttons',len(buttons))
by=collections.Counter()
for row in data:
 k=row['系统']
 by[k]+=1
 assert (P(row['证据目录'])/row['截图']).is_file()
 assert row['版本']=='2.0.1 (r2)' and row['标签是否吻合']==row['方向正确']=='True'
print('by system',by)
for key in ['横滚右','横滚左','中心未命中','仅边缘未命中','按钮重叠数','同排顶部差','同排底边差','动态加号顶部差','动态加号高度差']:
 print(key,collections.Counter(r[key] for r in data if float(r[key]or 0)))
for key in ['宽溢出','高溢出']:
 print(key,collections.Counter((r['系统'],r['控件组'],r[key])for r in buttons if float(r[key]or 0)>0).most_common(12))
print('Edge misses',collections.Counter((r['系统'],r['控件组'],r['中左右上下命中'])for r in buttons if r['中左右上下命中']!='11111').most_common(12))
print('Deltas',collections.Counter((r['系统'],r['语言'],r['页面'])for r in data if float(r['横滚右']) or float(r['横滚左'])).most_common(12))
for p in sorted(P('runs').glob('*/case.json')):
 m=json.loads(p.read_text());r=p.parent;fw=m['fw']
 if not m['code'].startswith('pkg-grid-') or m['result']!='executed':continue
 ev=events(r/'browser/evidence/ui.jsonl')
 errors=[(e['id'],str(e.get('detail'))[:110])for e in ev if e.get('result')=='review' or e['id']=='driver-error']
 show=[(e['id'],str(e['value'])[:60])for e in ev if e['id']in ['raw-draft','raw-clear','log.click.1.2','toggle.access.guard','toggle.access.monitor','verdict','complete']]
 print(m['code'],sum(e.get('result')=='match'for e in ev),'match',show,errors[:8])
 if '-grid-' in m['code']:
  print('Native tests',len([e for e in ev if e['id'].startswith('native.')]),'notice',len([e for e in ev if e['id'].startswith('notice-') and e.get('result')=='match']))
