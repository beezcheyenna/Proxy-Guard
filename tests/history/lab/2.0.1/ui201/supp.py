if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,hashlib,json,collections,re
def out(name,h):
 f=P('analysis/'+name+'.tsv').open('w',encoding='utf-8-sig',newline='');w=csv.writer(f,delimiter='\t')
 w.writerow(h.split());return w.writerow
links=out('实点标题','组 语言 选项 标题 for input 目标 关联文字 aria标签 初始 标题后 开关后 复原 实际点击 证据')
tabs=out('标签可视区','组 页面 选中标签 激活面板 标签 左裁切 右裁切 上裁切 下裁切 内部宽度 可视区宽度 点击后指向 截图')
switch=out('切换语言','组 场景 系统配置 要求语言 实际请求语言 HTML语言 标签一致 首项 截图')
reviews=out('专项观察','组 事件 实测 期望 详情 证据')
settings=out('依赖与选项','组 语言 位置 选项 选值 文本 控件宽 字体估算宽 可能截断 截图')
C=collections.Counter();S=collections.Counter();a=collections.Counter()
for p in sorted(P('runs').glob('*/case.json')):
 m=json.loads(p.read_text());code=m['code'];fw=m['fw']
 if m['result']!='executed' or not code.startswith('pkg-'):continue
 f=p.parent/'browser/evidence';path=f/'ui.jsonl'
 events=[json.loads(s) for s in path.read_text().splitlines()]
 cnt=collections.Counter()
 assert events[-1]['id']=='complete'
 for e in events:
  k=e['id'];v=e.get('value');d=e.get('detail');mch=e.get('result')
  if mch:cnt[mch]+=1
  if mch=='review'or k in ['http','js-error','driver-error']:
   reviews([code,k,str(v)[:245],str(e.get('expected',''))[:180],str(d)[:240],path])
  if k.startswith('bind.'):
   ln,key=k[5:].split('-',1);t=v['info']
   good=v['pre']!=v['viaBox'][0] and v['after'][0]==v['pre']
   C[(code,'checkbox changed')]+=good;C[(code,'title changed')]+=v['pre']!=v['change'][0]
   links([code,ln,key,t['text'],t['for'],t['input'],t['control'],str(t['labels']),t.get('aria'),v['pre'],v['change'][0],v['viaBox'][0],v['after'][0],good,path])
  if k.startswith('strip.'):
   name=k[6:];M=d['max'];w=d['width'];shot=f/('strip-'+name+'.png')
   tabs([code,name,d['key'],d['active'],d['label'],*[round(M[n],2)for n in ['left','right','top','bottom']],d['strip'][6],d['strip'][5],mch,shot if shot.is_file()else ''])
   S[(code,w,'checks')]+=1
   if max(M.values())>1:S[(code,w,'cut')]+=1
  if k.startswith('configured.'):
   data=d['data'];switch([code,k,d['k'],d['language'],d['hdr'],data['html'],mch,data['labels'][0],f/('configured-'+k[11:]+'.png')])
  if k.startswith('cycle.'):
   switch([code,k,'auto',k.split('-')[-1],'未采',d[0],mch,v[0][0],f/('cycle-'+k[6:]+'.png')])
  if k.startswith('setting.'):
   name=k[8:]
   for el,val,t,w,tw,font in d['selects']:
    settings([code,name[:2],name,el,val,t,w,tw,tw>w,f/(name+'.png')])
    if tw>w:a[name,el]+=1
 if not code.startswith('pkg-grid'):print(code,dict(cnt),[e['id']for e in events if e.get('result')=='review'][:7])
print(C,S,'long values',len(a),a.most_common(5))

