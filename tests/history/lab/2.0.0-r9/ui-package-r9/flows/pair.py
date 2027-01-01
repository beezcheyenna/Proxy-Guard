if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv
with P('flows/确认框.tsv').open('w') as f:
 w=csv.writer(f,delimiter='\t')
 w.writerow(['组','页面记录','视口宽','布局','控制框净距 px','右边缘或顶部差 px','恢复按钮 x/y/w/h','保留按钮 x/y/w/h','两按钮启用','启用按钮中心和距四边 2px 命中','两按钮文本未撑开','截图'])
 for row in json.loads(P('flows/index.json').read_text()):
  for name,item in row['values'].items():
   if not name.startswith('pair'):continue
   if name=='pair':
    c,d=item;size={'flows-02':390,'flows-03':360}[row['id']];pic='trial-view.png'
   else:
    c,d=item['buttons'];size=item['doc'][0];pic=name.replace('.','-')+'.png'
   x,y,r,h=c['box'];a,b,q,k=d['box']
   vertical=b>=y+h-.1
   w.writerow([row['id'],name,size,'竖排'if vertical else '横排',round((b-y-h)if vertical else(a-x-r),3),round(abs(x+r-a-q)if vertical else abs(y-b),3),c['box'],d['box'],not c['disabled'] and not d['disabled'],all(all(btn['hits'])for btn in (c,d)if not btn['disabled']),all(btn[key][0]>=btn[key][1]for btn in (c,d)for key in ('width','height')),pic])
