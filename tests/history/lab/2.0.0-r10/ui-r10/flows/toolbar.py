"""Summarize toolbar measurements from each clean install without modifying the VM output."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,collections
D=P('flows')
rows=[]
for c in json.loads((D/'index.json').read_text()):
 case=c['case']; directory=P('runs')/case/'browser/evidence'
 for e in map(json.loads,(directory/'ui.jsonl').read_text().splitlines()):
  if e['id']!='toolbar.render':continue
  print(c['id'],case,e.get('result'))
  for i,tool in enumerate(e['detail']):
   tag,caption=tool['tag'],tool['label']
   x,y,w,h=tool['box']; cw,sw,ch,sh=tool['text']
   rows.append([c['id'],i+1,tag,caption,tool['background'],tool['color'],tool['radius'],x,y,w,h,sw-cw,sh-ch,directory/'toolbar-installed.png'])
  print(rows[-7][4:7],rows[-6][4:7],[(r[7:13]) for r in rows[-7:]])
with (D/'工具栏实测.tsv').open('w')as f:
 out=csv.writer(f,delimiter='\t')
 out.writerow(['轮次','序号','标签','文案','背景色','文字色','圆角','X','Y','宽','高','文字横向溢出','文字纵向溢出','原图'])
 out.writerows(rows)
