if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,html,csv,hashlib
from pathlib import Path as P
out=P('output/narrow')
page=['''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>俄语下拉框逐档复测</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{background:#f6f8fc;color:#192e44;max-width:1050px;margin:auto;padding:1.5em 1em;font:16px/1.6 system-ui}h1{font-size:1.6em}h2{margin-top:1.8em;font-size:1.3em}section{background:white;border:1px solid #d4dee8;border-radius:10px;padding:12px}figure{margin:0;padding:8px 0;display:grid;grid-template-columns:80px 1fr 1fr;gap:6px;border-bottom:1px solid #e9eaf0;align-items:center}a{display:block;color:#22598f;max-width:100%}img{max-width:100%;height:auto;display:block}small{color:#52667d}@media(max-width:870px){figure{display:block}a{margin-top:12px}}@media(min-width:871px){small{display:none}}</style>
<small style="display:block">Proxy Guard 2.0.2-r10 · 隔离复测</small><h1>俄语下拉框在不同屏宽下的显示</h1><p>每组标题显示当前选项的完整原文。下方是两台虚拟路由器上实际选中该项的截图。左侧数字是浏览器视口宽度。点击图片可查看原始尺寸。</p>''']
metrics=[];fw={'is24':'iStoreOS','ow24':'OpenWrt'}
for k,heading in [('proxy_client','代理客户端'),('check_mode','连接检测方式'),('exit_provider','出口检测方式'),('schedule_repeat','重复方式')]:
 for w in [320,328,336,344,352,360,375,390,412]:
  imgs=[]
  for code,label in fw.items():
   d=out/code;log=[json.loads(s)for s in (d/'ui.jsonl').read_text().splitlines()]
   assert log[-1]['id']=='complete' and log[-1]['value'] and any(x['id']=='version'and x['result']=='match'for x in log)
   a,=[x['value']for x in log if x['id']==k+'-'+str(w)];assert a['vw']==w
   if k=='proxy_client':assert a['value']=='auto' and a['full'].strip()=='Автоопределение' and a['label']=='Автоопределение'
   p=d/(code+'-'+k+'-'+str(w)+'.png');q=p.relative_to(out)
   metrics.append([label,k,w,a['w'],a['full'],a['value'],a['over'],str(q),hashlib.sha256(p.read_bytes()).hexdigest()])
   imgs.append(f'<a href="{q}"><small>{label}</small><img alt="{label} {w}px" src="{q}"></a>')
  if w==320:page.append('<h2>'+heading+' · '+html.escape(a['full'])+'</h2><section><figure><b>屏宽</b><b>iStoreOS</b><b>OpenWrt</b></figure>')
  page.append(f'<figure><b>{w} px</b>'+''.join(imgs)+'</figure>')
 page.append('</section>')
page.append('</html>');(out/'俄语下拉框.html').write_text('\n'.join(page))
with open('checks/narrow.tsv','w')as f:
 writer=csv.writer(f,delimiter='\t',lineterminator='\n');writer.writerow('theme field width controlWidth text value overflow png sha256'.split());writer.writerows(metrics)
print(len(metrics),'select captures')
