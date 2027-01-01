if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import collections,hashlib,json,csv,os,re,sys
Q=P.cwd()
assert Q.name=='2.0.1'
out=P('status')
sig=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
def rows(f):
 return list(map(json.loads,f.read_text().splitlines()))if f.is_file()else []
def put(f,header,t):
 with (out/f).open('w',encoding='utf-8-sig',newline='')as a:
  w=csv.writer(a,delimiter='\t')
  w.writerow(header.split());w.writerows(t)
def has_secrets(v):
 return re.search(r'(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|(?:passw(?:or)?d|secret|bearer|session|token)\s*[:=]\s*\S+',v)
manifest=json.load(open('checks/r2.json'))
allcases={}
panels=[];matches=[];cases=[];logrows=[];shots=[];partial=[];compare=[];text=[];clicks=[]
for case in sorted(P('runs').glob('*/case.json')):
 m=json.loads(case.read_text());key=m['code'];fw=m['fw']
 if not key.startswith('status-'):continue
 r=case.parent
 if m['result']=='in-progress':continue
 a=r/fw/'evidence';b=r/'browser/evidence'
 js=rows(b/'ui.jsonl');ev={v['id']:v.get('value')for v in js}
 st=rows(a/'stages.jsonl');guest=rows(a/'checks.jsonl');checked=[x for x in js if x.get('result')=='match'];reviews=[x for x in js if x.get('result')=='review'];guestfail=[x for x in guest if x.get('result')!='ok']
 print(key,m['result'],len(js),'events',len(checked),'match',len(st),'router stages',len(guest)-len(guestfail),'guest matches',len(reviews),'reviews',len(guestfail),'guest reviews')
 for x in reviews+guestfail:print(str(x)[:270])
 if 'driver-error'in ev:print('driver-error',ev['driver-error'][:240])
 print('http',collections.Counter((x['value'],x.get('detail')) for x in js if x['id']=='http'),'js',collections.Counter(str(x['value'])[:90]for x in js if x['id']=='js-error'))
 f=P(m['script'])
 assert sig(f/'runner.py')==m['runner']
 assert all(sig(f/n)==v for n,v in m['kit'].items()if n.startswith(('guest/','ui/')))
 pkg=next(n for n in m['kit'] if n.endswith('.apk'))
 assert manifest['items'][pkg]==m['kit'][pkg]==sig(P('candidate')/pkg)
 hashes=(r/fw/'resources.txt').read_text()if (r/fw/'resources.txt').exists()else''
 if hashes:
  root=P('src/package/root')
  for k in [*root.glob('usr/lib/lua/luci/i18n/proxy-guard.*.lmo'),root/'usr/lib/proxy-guard/fast-watch.uc']:
   assert sig(k)+'  /'+str(k.relative_to(root)) in hashes
  for k in (root/'www/luci-static/resources').rglob('*.js'):assert hashlib.sha256(k.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')).hexdigest()in hashes
  assert '"version": "2.0.1"' in hashes and '"package_release": 2'in hashes
  if ev.get('build'):assert ev.get('build')=='2.0.1 (r2)'
  assert sig(P('candidate')/pkg) in (r/fw/'verify.txt').read_text()
 seen=set()
 for x in st:
  s=x['state'];label=x['name']
  assert (s.get('package_release'),s.get('version'))==(2,'2.0.1')
  print(label,x['mode'],s['mode'],s['phase'],s['enforcement'],s['block_reasons'],s['heartbeat'].get('connectivity_ok'),x['paths'])
  compare.append([key,label,x['t'],x['mode'],s['mode'],s['phase'],s['enforcement'],s['block_reasons'],s['heartbeat'].get('connectivity_ok'),s['exit_check'].get('outcome'),s['fast_watch'].get('phase'),*x['paths'],'../'+str(a/'stages.jsonl')])
  for row in x['history']:
   unique=(row['time'],row['message'],row['level'])
   if unique in seen:continue
   seen.add(unique)
   logrows.append([key,label,row['time'],row['event'],row['level'],row['message'],'../'+str(a/'stages.jsonl')])
 for x in js:
  label=x['id']
  if 'result'in x:
   matches.append([key,'Chromium',label,x['result'],str(x['value'])[:220],str(x['expected'])[:220],'../'+str(b/'ui.jsonl')])
  if label.startswith('panel.'):
   name=label[6:];v=x['value'];assert not has_secrets(str(v))
   control=b/(name+'-panel.png')
   logshot=b/(name+'-events.png')
   for k,item in v['rows']:panels.append([key,name,x['t'],v['h'],v['width'],v['doc'],k,item,'../'+str(control)])
   for i,line in enumerate(v['log']):
    for l in line.splitlines():
     text.append([key,name,i,l,'../'+str(b/'ui.jsonl')])
   for typ,p in [('状态',control),('事件',logshot)]:
    if m["result"]=="executed" and p.exists():shots.append([key,name,typ,v['width'],v['h'],sig(p),'../'+str(p)])
   if name.endswith('-after'):
    tail=b/(name.split('-')[0]+'-tail-events.png')
    if tail.exists():shots.append([key,name,'事件末行',v['width'],v['h'],sig(tail),'../'+str(tail)])
  if label.startswith('terms'):print(label,x['value'])
 for x in guest:
  matches.append([key,'LuCI/路由',x['key'],x['result'],str(x['seen'])[:220],str(x['want'])[:220],'../'+str(a/'checks.jsonl')])
 taps=rows(b/'clicks.jsonl');rpc=rows(b/'rpc.jsonl')
 for x in taps:clicks.append([key,x['at'],x['key'],x.get('xy'),x.get('hits'),x.get('disabled'),'../'+str(b/'clicks.jsonl')])
 data={'dir':str(r),'fw':fw,'result':m['result'],'variant':m['variant'],'routerExit':m.get(fw,{}).get('exit'),'browserExit':m.get('browser',{}).get('exit'),'jsPassed':len(checked),'jsReview':[x['id']for x in reviews],'guestPassed':len(guest)-len(guestfail),'guestReview':[x['key']for x in guestfail],'stages':len(st),'events':len(seen),'clicks':len(taps),'rpc':len(rpc),'png':len(list(b.glob('*.png'))),'complete':ev.get('complete'),'driverError':ev.get('driver-error'),'httpCount':sum(x['id']=='http'for x in js),'jsErrorCount':sum(x['id']=='js-error'for x in js)}
 allcases[key]=data
 cases.append([key,fw,m['result'],data['routerExit'],data['browserExit'],len(checked),len(reviews),len(guest),len(guestfail),len(st),len(taps),len(rpc),data['png'],sig(P('candidate')/pkg),'../'+str(case)])
put('场景.tsv','组 固件 脚本结果 路由退出 浏览器退出 匹配 浏览器观察 路由项 路由观察 阶段数 点击 RPC 图数 包SHA256 记录',cases)
put('状态行.tsv','组 阶段 时间 标题 视口 文档 标签 值 截图',panels)
put('实际放行.tsv','组 阶段 单调时钟 UCI模式 RPC模式 运行阶段 放行状态 阻断原因 HTTPS 出口校验 快检阶段 IPv4_TCP IPv4_UDP IPv6_TCP IPv6_UDP 证据',compare)
put('事件原文.tsv','组 出现阶段 时间 事件 级别 原文 记录',logrows)
put('日志显示.tsv','组 阶段 分区 文案 记录',text)
put('交互明细.tsv','组 时间 键 位置 中左右上下 禁用 记录',clicks)
put('检查.tsv','组 来源 项 结果 观察 期望 记录',matches)
put('局部截图.tsv','组 阶段 区域 宽度 标题 SHA256 路径',shots)
(out/'results.json').write_text(json.dumps(allcases,indent=2,ensure_ascii=False))
