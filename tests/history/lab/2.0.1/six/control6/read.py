if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,csv,collections,re
Q=P.cwd();d=P('control6')
assert Q.name=='2.0.1'
def hashfile(p):
 return hashlib.sha256(p.read_bytes()).hexdigest()
def dump(name,labels,rows):
 with (d/name).open('w',newline='',encoding='utf-8-sig') as f:
  t=csv.writer(f,delimiter='\t')
  t.writerow(labels.split())
  t.writerows(rows)
flags=[];options=[];events=[];cases=[];captures=[]
expected={}
for lang in ('ru','ja','en','zh','fa'):
 raw=P('src/package/i18n/'+('zh-cn' if lang=='zh' else lang)+'.po').read_text()
 translation={json.loads(k):json.loads(v)for k,v in re.findall(r'^msgid (".*")\nmsgstr (".*")$',raw,re.M)if k!='""'}
 expected[lang]=[[str(i),translation[msg] or msg] for i,msg in enumerate(['Standard heartbeat','Detailed diagnostics'])]
lst=[]
for p in sorted(P('runs').glob('*/case.json')):
 m=json.loads(p.read_text())
 if not m['code'].startswith("six-controls-"):continue
 a=m['code'];fw=m['fw'];r=p.parent
 e=r/'browser/evidence'
 if m['result']!='executed':
  print(a,m['result'])
  continue
 assert m['client']=='none'
 kit=m['kit'];installed=m['installed_line']
 exe=P(m['script'])/'runner.py'
 assert hashfile(exe)==m['runner']
 assert hashfile(P(m['script'])/'ui/check.cjs')==kit['ui/check.cjs']
 pkg=next(k for k in kit if k.endswith(('.ipk','.apk')))
 assert hashfile(P('candidate')/pkg)==kit[pkg]
 f=r/fw/'resources.txt'
 assert hashfile(P('src/package/root/www/luci-static/resources/view/proxy-guard/raw.js')) in f.read_text()
 assert hashlib.sha256(P('src/package/root/www/luci-static/resources/view/proxy-guard/overview.js').read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')).hexdigest() in f.read_text()
 for role in [fw,'browser']:assert m[role]['exit']==0
 raw=e/'ui.jsonl'
 data=[json.loads(v) for v in raw.read_text().splitlines()]
 counts=collections.Counter(v.get('result') for v in data if 'result' in v)
 print(a,counts)
 info={v['id']:v for v in data}
 for z in data:
  key=z['id'];v=z.get('value');exp=z.get('expected');detail=z.get('detail');score=z.get('result','')
  if score=='review':
   print(key,str(v)[:150],str(exp)[:150])
  if key.startswith('ax.'):
   name=key[3:]
   l,opt=name.split('-',1)
   st=info['toggle.'+name]
   flags.append([a,l,detail['width'],opt,detail['info']['title'],detail['ax'].get('name'),detail['end'].get('name'),detail['ax'].get('role'),detail['ax'].get('ignored'),detail['info'].get('input'),detail['info'].get('labelledby'),detail['clickable'],score,detail['start'],*st['value'],st['result'],raw])
  if key.startswith('endpoint.'):
   name=key[9:]
   l,value=name.split('-')
   s=info['fit.'+name]
   edge=detail['cwidth']-detail['tw']-detail['pad']
   wanted=expected[l]
   helpExpected=[o+' · https://hb.pghb.app/'+('f'if key=='1'else'')for key,o in wanted]
   labelsOK=detail['values']==wanted and detail['text']==wanted[int(value)][1]
   textOK=all(word in detail['rendered'] for word in helpExpected)
   if not(labelsOK and textOK):print('LANG',a,l,name,detail['values'],detail['rendered'][:225])
   options.append([a,l,detail['width'],detail['dir'],value,detail['text'],detail['help'],detail['rendered'],detail['cwidth'],detail['pad'],detail['tw'],round(edge,2),len(detail['edges']),score,s['result'],labelsOK,textOK,e/(name+'-field.png'),e/(name+'-control.png')])
  if key.startswith('land-') or key in ('http','js-error','driver-error','prompt')or score=='review':
   events.append([a,key,str(v).split('\n')[0][:240],str(exp)[:185],score,raw])
 for shot in sorted(e.glob('*.png')):
  captures.append([a,shot.name,hashfile(shot),shot])
 cases.append([a,fw,installed,kit[pkg],kit['ui/check.cjs'],counts['match'],counts['review'],len(list(e.glob('*.png'))),str(p)])
 lst.extend([p,raw,r/fw/'verify.txt',r/fw/'resources.txt',r/'browser/ui-tail.txt',*sorted(e.glob("*.png"))])
dump('名称与点击.tsv','组 语言 宽度 选项 标题 Chromium名称 复原后名称 角色 忽略 ID aria-labelledby 角色按名可定位数 无障碍 初始 标题切换 标题复原 控件切换 控件复原 点击 事件记录',flags)
dump('选项与说明.tsv','组 语言 宽度 方向 值 文本 帮助文字 节点可见文本 下拉框宽 内边距 估算字宽 估算余量 文字越界数 地址与选值 宽度 译文一致 两组对应网址可见 局部图 视口图',options)
dump('事件.tsv','组 事件 实际 期望 判断 路径',events)
dump('截图.tsv','组 文件 SHA256 路径',captures)
dump('实装.tsv','组 环境 版本 包SHA256 浏览器脚本SHA256 符合 待核 截图数 路径',cases)
groups=collections.Counter((a,b) for a,b,*_ in flags)
print('flags',len(flags),groups,'AX',sum(row[12]=='match'for row in flags),'click',sum(row[18]=='match'for row in flags))
print('opts',len(options),'values',sum(row[13]=='match'for row in options),'fit',sum(row[14]=='match'for row in options))
print('events',collections.Counter(row[1]for row in events),'screens',len(captures))
if len(cases)==2:
 assert len(flags)==60 and len(options)==20
 assert all(k==10 for k in groups.values())
 assert len(set(tuple(v[:2]+[v[4]])for v in options))==20
 assert all(P(v[-1]).is_file() and P(v[-2]).is_file()for v in options)
 with (d/'files.sha256').open('w') as f:
  for file in sorted(lst+list(v for v in d.glob('*')if v.name!='files.sha256' and v.is_file())+list(p for p in P('scripts/control6').rglob('*')if p.is_file())):
   f.write(hashfile(file)+'  '+str(file)+'\n')

