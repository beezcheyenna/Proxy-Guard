if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,os,json,collections,itertools,csv,re,hashlib
from pathlib import Path as P
out=P('analysis')
tabs={'general':'enabled mode socks_port','scope':'ipv6_protect interfaces sources4 sources6 local4 local6 proxy_ports dns_ports','connection':'check_mode public_hb_interval public_hb_timeout public_hb_fail public_hb_recover public_hb_sensitive_interval exit_check targets interval timeout min_success fail_threshold recover_threshold web_sensitive_interval','schedule':'schedule_enabled schedule_utc_offset schedule_repeat schedule_weekdays schedule_start schedule_end','fast':'proxy_client passwall_watch startup_grace udp_check','health':'self_heal self_heal_stale self_heal_cooldown self_heal_limit self_heal_window resource_monitor log_kib debug','api':'api_enabled diagnostics_enabled api_default_seconds api_max_seconds'}
mapping={key:k for k,fields in tabs.items() for key in fields.split()}
def writefile(name,columns):
 fd=(out/name).open('w',encoding='utf-8-sig',newline=''); wr=csv.writer(fd);wr.writerow(columns.split());return wr.writerow
write=writefile('UI实测矩阵.csv','系统 固件 主题 语言 文档语言 方向 视口宽 高 页面 宽度实测 横滚右 横滚左 版本 标签是否吻合 控件采样数 页面按钮数 中心未命中 滚动后中心仍未命中 仅边缘未命中 同排顶部差 同排底边差 工具区横间隙最小 工具区纵间隙最小 工具区水平越界数 按钮重叠数 动态加号顶部差 动态加号高度差 加号边缘未命中数 方向正确 截图 证据目录')
button=writefile('按钮测量.csv','系统 页面 控件组 key 文字 x y 宽 高 行高 宽溢出 高溢出 中左右上下命中 再滚动后 Disabled TabIndex 截图')
runtime=writefile('运行环境.csv','用例 状态 镜像 版本 主题路径 主题包 LuCI 插件包 版本号核实 UI四资源核实 x86包核实 来宾数 退出码 路径')
messages=writefile('多语言读回.csv','系统 文档语言 提示语言 状态 标签 控件 第三方风险提示')
summary={}
def first(seq):return next(iter(seq),'')
def slurp(p):return p.read_text().strip()if p.is_file()else''
def gaps(lst):
 d=[0,0,[],[],0]
 for u,v in itertools.combinations(lst,2):
  x,y,w,h=u['r'];a,b,c,e=v['r']
  dx=round(max(a-x-w,x-a-c),2);dy=round(max(b-y-h,y-b-e),2)
  if dy<-.1:
   d[0]=max(d[0],round(abs(b-y),2));d[1]=max(d[1],round(abs(b+e-y-h),2));d[2].append(dx)
  elif dx<-.1:d[3].append(dy)
  if dy<-.1 and dx<-.1:d[4]+=1
 return d[0],d[1],min(d[2],default=''),min(d[3],default=''),d[4]
def check(r):
 meta=json.loads((r/'case.json').read_text());fw=meta['fw'];dest=r/fw
 if meta['result']!='executed' or not meta['code'].startswith('pkg-grid-') or meta['code']=='reader' or meta['code'].startswith('upgrade-'):return
 release=slurp(dest/'base.txt');ver=first(x.split('=',1)[1].strip("'")for x in release.splitlines() if x.startswith('DISTRIB_DESCRIPTION='))
 res=slurp(dest/'resources.txt');theme=first(x for x in res.splitlines() if x.startswith('/luci-static/')).split('/')[-1]
 if meta['script'].endswith(('/bs','/control')) and '/luci-static/bootstrap/' in slurp(r/'browser/evidence/ui.jsonl'):theme='bootstrap'
 info=slurp(dest/'evidence/packages-after').splitlines()
 th=first(x for x in info if x.startswith('luci-theme-'+theme)).split(' x86_64')[0].split(' noarch')[0]
 lc=first(x for x in info if x.startswith('luci-base')).split(' x86_64')[0].split(' noarch')[0]
 app=first(x for x in info if x.startswith('luci-app-proxy-guard')).split(' x86_64')[0]
 hashcheck=all(hashlib.sha256(p.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')).hexdigest()in res for p in P('src/package/root/www/luci-static/resources').rglob('*.js'))
 vv=slurp(dest/'verify.txt');digest=first(x.split()[0]for x in slurp(P('candidate/SHA256SUMS')).splitlines()if 'x86_64.'+('ipk' if fw.endswith('24') else 'apk')in x)
 code=meta['code'];exits=[x.get('exit') for x in meta.values() if isinstance(x,dict)and 'base_chain'in x]
 runtime([code,meta['result'],fw,ver,theme,th,lc,app,('2.0.1-2'in app or '2.0.1-r2'in app)and '"package_release": 2'in res and '"version": "2.0.1"'in res,hashcheck,bool(digest and digest in vv),len(exits),str(exits),r])
 if '-grid-' not in code or meta['result']!='executed':return
 folder=r/'browser/evidence'
 events=[json.loads(l)for l in (folder/'ui.jsonl').read_text().splitlines()]
 data={z['id']:z['value']for z in events}
 metrics=collections.Counter();fails=collections.Counter();miss=collections.Counter();outside=[];img=0
 for k,v in data.items():
  if k.startswith('language.'):
   loc=k.split('.')[1];lang=loc.split('-')[0]
   messages([fw,data['land-'+loc][0],lang,v[2],' | '.join(a[2]for a in v[0]),' | '.join(v[1]),first(first(e.get('detail',[]))for e in events if e['id'].startswith('notice-after.'+lang))])
  if not k.startswith('geometry.'):continue
  label=k[9:];lang,w,tab=label.split('-',2);w=int(w);wanted=tab.split('-')[0];modal=tab=='wizard'
  matches=modal or v.get('active')==wanted
  ctrls=[]
  for x in v['controls']:
   key=x.get('key')
   if key and key not in mapping:fails['unknown:'+key]+=1
   if key and mapping.get(key)!=wanted:continue
   if not modal and (x['r'][0]<-1000 or x.get('group')=='pg-setup-footer' or x['id'].startswith('pg-setup-')):continue
   ctrls.append(x)
  btns=[x for x in ctrls if x['tag']=='BUTTON' or 'cbi-button'in x['id'] or x.get('group')=='pg-tools-row']
  tools=[x for x in btns if x.get('group')=='pg-tools-row']
  if len(tools)!=7 and not modal:fails['missing tools']+=1
  tops,ends,gh,gv,over=gaps(tools)
  plus=[x for x in btns if 'cbi-button-add'in x['id']]
  off=sum(x['r'][0]<-.05 or sum(x['r'][::2])>w+.05 for x in tools)
  fn=label+'.png';img+=int((folder/fn).is_file())
  cen=sum(x['hits'][0]=='0'for x in btns)
  und=sum(x.get('scrolled',x['hits'])[0]=='0'for x in btns)
  edge=sum(x['hits'][0]=='1'and x['hits']!='11111'for x in btns)
  for b in btns:
   button([fw,label,b.get('group',''),b.get('key',''),b['text'].replace('\n',' '),*b['r'],b['line'],*b['delta'],b['hits'],b.get('scrolled',''),b['disabled'],b['tab'],fn])
   if b.get('scrolled',b['hits'])[0]=='0':miss[(b.get('group','?'),b['id'][:20],str(b.get('center',''))[:32])]+=1
   if b['delta'][0]>1 or b['delta'][1]>1:fails['clip? '+b.get('group','?')]+=1
  top=max([abs(b['pair'][0])for b in plus if 'pair'in b],default='')
  height=max([abs(b['pair'][1])for b in plus if 'pair'in b],default='')
  bad=sum(b['hits']!='11111'for b in plus)
  write([fw,ver,theme,lang,v['lang'],v['dir'],w,v['viewport'][1],tab,v['doc'][1],v['maxX'],v['minX'],v['version'],matches,len(ctrls),len(btns),cen,und,edge,tops,ends,gh,gv,off,over,top,height,bad,v['dir']==('rtl' if lang=='fa' else 'ltr'),fn,folder])
  metrics.update(dict(frames=1,buttons=len(btns),centerMiss=cen,unresolved=und,edgeOnly=edge,deltaRows=bool(tops or ends),overlap=over,offTools=off,plusEdge=bad,plusY=bool(top or height),tabs=not matches,versionMismatch=v['version']!='2.0.1 (r2)',controls=len(ctrls)))
  if v['maxX']or v['minX']:outside.append([label,v['maxX'],v['minX']])
 checks=[e['id'] for e in events if e.get('result')=='review'or e['id']in ['js-error','driver-error'] or (e['id']=='http' and not(e['value']==403 and e['detail']=='/cgi-bin/luci/'))]
 summary[fw]=dict(folder=str(folder),release=ver,theme=th,runtime=data['runtime'],metrics=metrics,files=img,shots=len(list(folder.glob('*.png'))),outside=outside,watch=fails,miss={str(k):v for k,v in miss.items()},checks=checks,notice=sum(e['id'].startswith('notice-')and e.get('result')=='match'for e in events),done=data.get('complete'))
for r in sorted(P('runs').glob('*')):
 if (r/'case.json').is_file():check(r)
(out/'matrix-summary.json').write_text(json.dumps(summary,indent=1,ensure_ascii=False))
for k,s in summary.items():print(k,str(s['metrics']),s['files'],s['shots'],s['notice'],s['watch'],str(s['miss'])[:250],str(s['checks'])[:125])
