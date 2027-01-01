if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from passwall_analysis import *
def timeline(x):
 start=next(z['t']for z in evidence(x,'milestones')if z['step']=='natural:start')
 end=next(z['t']for z in evidence(x,'milestones')if z['step']=='natural:end')
 rows=[]
 def emit(stamp,source,event,value='',finish=''):
  if not start<=stamp<=end:return
  rows.append([key(x),round(stamp-start,3),round(stamp,3),round(finish,3)if finish!=''else '',source,event,value])
 for z in evidence(x,'milestones'):
  if z['step'].startswith(('window:','natural:')):emit(z['t'],'测试阶段',z['step'],z.get('window',''))
 for z in evidence(x,'ping'):
  if z['t']<=end:emit(z['start'],'ICMP',z['target'],'成功'if z['ok']else'超时',z['t'])
 for z in evidence(x,'product-events'):
  r=z['entry'];t=r.get('recorded_uptime')
  if isinstance(t,(float,int))and r.get('event')in ('passwall_path','healthy','probe','fast_restored','fast_normal','blocked'):emit(t,'产品日志',r.get('event'),str(r.get('message',''))[:122])
 last=None
 for z in evidence(x,'path-audit'):
  if z['set']!=last:emit(z['t'],'路径','动态集合标识变化')
  last=z['set']
  emit(z['t'],'路径','核验结果标识一致'if z['match']else'核验结果标识不同','核验中' if z['busy']else'已请求'if z['requested']else'')
 for z in evidence(x,'https'):
  if z.get('host')in ('hb.pghb.app','one.test','two.test'):emit(z['t'],'隔离检测站点',z['host'],z['status'])
 for z in evidence(x,'visits'):
  if z['t']<=end:emit(z['start'],'访问','经 DNS 访问站点',z.get('code',z.get('err')),z['t'])
 rx={v['tag']for v in evidence(x,'arrivals')}
 for z in evidence(x,'sent'):
  got=sum(p['tag']in rx for p in z['probes']);ok=sum(p['echo']for p in z['probes'])
  if z['t']<=end:emit(z['start'],'LAN 收发','四路第 '+str(z['n'])+' 组',f'抵达 {got} · 回应 {ok}',z['t'])
 for z in evidence(x,'file-events'):
  if z.get('name')=='status.json':
   v=z['value'];emit(z['t'],'插件状态',v.get('reason'),(v.get('lease_write')or{}).get('result'))
 for z in evidence(x,'kernel'):
  if z['ifaces']:
   empty=[k for k,v in z['ifaces'].items()if not v];emit(z['t'],'内核','不含 br-lan 的集合',','.join(empty)if empty else '全部包含')
 return sorted(rows,key=lambda r:r[1])
def choice(x):
 desc=[]
 if key(x)=='priority/003':desc.append('同脚本基准')
 if 'waves'in x['args']:desc.append('两轮访问')
 if 'builtin'in x['args']:desc.append('预装域名表')
 elif 'dyn'in x['args']:desc.append('独立 dnsmasq')
 elif 'coredns'in x['args']:desc.append('客户端 dnsmasq')
 elif 'native'in x['args']or x['scene']=='ui-flicker':desc.append('客户端默认 DNS')
 else:desc.append('初始访问对照')
 if 'bursts'in x['args']:desc.append('间歇访问')
 if x['scene']=='houseweb':desc.append('第三方 HTTPS')
 if 'watch0'in x['args']:desc.append('仅关服务监视')
 if 'log0'in x['args']:desc.append('仅关日志监视')
 if 'fixed'in x['args']:desc.append('固定地址')
 if 'unwatched'in x['args']:desc.append('不监视服务')
 if 'plainonly'in x['args']:desc.append('未开启插件')
 if 'bursts'in x['args']:desc.append('间歇访问')
 if x['scene']=='ui-flicker':desc.append('同步看 LuCI')
 return ' · '.join(desc)
def ratio(q,k):
 z=q.get(k,{})
 return str(z['miss'])+'/'+str(z['sample']) if z else '—'
def waves(x,w):
 milestones=evidence(x,'milestones')
 sections=[z for z in milestones if z['step'].startswith('window:')]
 if not sections:return []
 out=[]
 for a,b in zip(sections[::2],sections[1::2]):
  assert a['window']==b['window']
  def span(group):return [z for z in evidence(x,group)if a['t']<=z.get('start',z['t'])and z['t']<=b['t']]
  sent=span('sent');arrived={i['tag']for i in evidence(x,'arrivals')};miss=sum(all(t['tag']not in arrived for t in u['probes']) for u in sent)
  row={'case':key(x),'window':a['window'],'elapsed':round(b['t']-a['t'],2),'from':a['t'],'to':b['t'],'groups':len(sent),'missing':miss,'visits':dict(Counter(str(h.get('code')or h.get('err')) for h in span('visits')))}
  for p in ('wan4','wan6','gateway4','gateway6'):
   zs=[z for z in span('ping')if z['target']==p]
   row[p]={'sample':len(zs),'miss':sum(not z['ok'] for z in zs)}
  row['events']=sum(h['table']=='passwall'and h['op']in(12,14)for h in span('events'))
  row['state']=dict(Counter(z['value'].get('reason')for z in span('file-events')if z['name']=='status.json'))
  out.append(row)
 return out
def details(cases):

 chosen=[x for x in cases if x['outcome']=='executed'and x['scene']in ('house','houseweb','ui-flicker') and 'edge' not in x['args'] and 'transitions' not in x['args']]
 linesout=[];table=[];stages=[];periods=[];known={};rows=[]
 for x in sorted(chosen,key=lambda x:(key(x)!='pw-ping/000',key(x))):
  q=resolution(x)
  if not q:continue
  known[key(x)]=q
  label=choice(x)
  allvis=sum(q['visits'].values())
  q['category']=label
  p4=q.get('wan4')
  fw=sum(q['steady_client_changes'].values())
  spans=waves(x,q);periods.extend(spans)
  for c in spans:
   if not 'waves'in x['args']:continue
   phase=c['window'].replace('quiet-','空闲 ').replace('browse-','访问 ')
   count=str(c['events'])
   if q['event_cap']and c['to']>q['raw_end_s']+q['window'][0]:count='≥'+count if c['events']else '未覆盖'
   stages.append([xref(x),phase,round(c['elapsed']),count,ratio(c,'wan4'),ratio(c,'wan6'),f"{c['missing']}/{c['groups']}"])
  table.append([xref(x),platform(x),label,round(q['seconds']),('≥'if q['event_cap']else'')+str(fw),q['revisions'] if 'dyn'not in x['args'] and x['group']!='home3'else '—',len(q['wait']),ratio(q,'wan4'),ratio(q,'wan6'),ratio(q,'gateway4'),ratio(q,'gateway6'),str(q['no_rx'])+'/'+str(q['groups']),str(q['visits'].get('204',0))+'/'+str(allvis)])
  for person in ['wan4','wan6','gateway4','gateway6']:
   if person not in q:continue
   for j,window in enumerate(q[person]['episodes']):
    rows.append([key(x),x['run'],person,j+1,window['from'],window['last'],window['first_next_success'],window['samples'],window.get('wait_firewall',''),window.get('tcp_udp_no_arrivals','')])
  linesout.append(q)
 dump(out/'passwall.json',linesout);dump(out/'passwall-windows.json',periods)
 sheet('ping-loss.csv','编号 证据目录 目标 序号 首次丢包秒数 末次丢包秒数 后续首个成功秒数 丢包个数 邻近核验等待采样 邻近四路均未到达组'.split(),rows)
 matrix=tbl(['编号','系统','场景','秒','集合事件','标识变化','核验等待段','外侧 v4 丢包','外侧 v6 丢包','网关 v4 丢包','网关 v6 丢包','四路均未抵达','页面成功'],table)
 phases=tbl(['编号','负载','秒','集合事件','外侧 v4 丢包','外侧 v6 丢包','四路均未抵达'],stages) if stages else ''
 return known,matrix,phases

