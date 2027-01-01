if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re,json,csv,hashlib,collections
out=P('analysis')
def generate(name,fields):
 w=csv.writer((out/name).open('w',encoding='utf-8-sig',newline=''))
 w.writerow(fields.split());return w.writerow
focus=generate('键盘焦点.csv','组 宽度 活动标签 焦点控件 所在面板 面板激活 高度 透明度 初始 按下方向键 切换标签读回 写入RPC 应用结果 全新刷新值 本组初始UCI 本组结束UCI 保护开关 记录')
zoom=generate('原生缩放.csv','组 浏览器宽度 原生缩放比例 DPR 视口宽 视口高 页面 文档宽 横滚 原图')
width=generate('边界专项.csv','组 事项 读数 证据')
rec={}
for p in sorted(P('runs').glob('*/case.json')):
 m=json.loads(p.read_text());fw=m['fw'];r=p.parent;group=m['code']
 if not group.startswith('extra-')or m['result']!='executed':continue
 log=r/'browser/evidence/ui.jsonl'
 events=[json.loads(l)for l in log.open()];d={e['id']:e['value']for e in events}
 def uci(k,phase):
  h=re.search("option "+k+" '([^']*)'",(r/fw/('ui-'+phase+'.txt')).read_text())
  return h[1] if h else ''
 rpc=[e['value']for e in events if e['id']=='form.rpc']
 summaries=dict(scenario=group,case=str(r),theme=next((v['theme'][:1]for k,v in d.items()if k.startswith('geometry.')and v['theme']),None),reviews=[(e['id'],str(e.get('detail'))[:170])for e in events if e.get('result')=='review'],done=d.get('complete'),tests={k:v for k,v in d.items() if k.startswith('action.')})
 for w in (320,1440):
  k='hidden-'+str(w);a=d.get(k+'.tab')
  if not a:continue
  pane=next((v for v in a['path'] if v.get('tab')),{})
  focus([group,w,a['active'],a['focus'],pane.get('tab'),pane.get('active'),pane.get('rect',{}).get('height'),pane.get('opacity'),a['selected'],d.get(k+'.changed',{}).get('selected'),d.get(k+'.revealed'),*[([z['write']for z in rpc if 'write'in z],[z.get('ok')for z in rpc if z.get('method')=='apply'],d.get('tested.reload')) if w==320 and 'tested.reload'in d else ('','','')][0],uci('check_mode','before'),uci('check_mode','after'),uci('enabled','after'),log])
 for k,v in d.items():
  if k.startswith('geometry.zoom-'):
   token=k.split('-');zoom([group,token[1],d.get('zoom.readback.'+'-'.join(token[:3]).split('.')[1]),v['dpr'],*v['viewport'],token[3],v['doc'][1],v['maxX'],log.parent/(k[9:]+'.png')])
  if k.startswith(('edge.zh','edge.ja','edge.en')):
   v={a:v[a]for a in ['rect','hits','following']}
  elif k.startswith('geometry.dialog-'):
   v=[(c['text'],c['r'],c['hits'])for c in v['controls']if c['tag']=='BUTTON']
  elif re.match('^(ru|ja)-actions-',k):
   v=[(x['label'],x['width'],x['rect']['width'],x['rect']['y'],x['hit']) for x in v]
  elif k.startswith('banner-'):v=[v['doc'],v['dx'],v['indicators'][-1:],[(x['full'],x['remove']) for x in v['links']]]
  elif not k.startswith(('tested.','log.click.','feedback.','save.reloaded','reset.restored','plus.works','delete.works','pinch','zoom.extension','offtab.focus','raw.')):continue
  width([group,k,json.dumps(v,ensure_ascii=False),log])
 rec[group]=summaries
(out/'专项记录.json').write_text(json.dumps(rec,ensure_ascii=False,indent=1))
for k,x in rec.items(): print(k,x['done'],x['reviews'])
