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
def timefiles(cases):
 ids=[('pw-ping',0),('pw-waves',0),('pw-waves',1),('pw-setting',0),('pw-setting',1),('pw-reference',0)]
 result=[]
 for g,i in ids:
  x=id2run(cases,g,i)
  if x['outcome']=='executed':result+=timeline(x)
 sheet('passwall-timeline.csv',['编号','相对秒数','开机秒数','等待结束秒数','来源','事件','值'],result)
def choice(x):
 desc=[]
 if x['group']=='pw-reference':desc.append('同脚本基准')
 if 'waves'in x['args']:desc.append('两轮访问')
 if 'builtin'in x['args']:desc.append('预装域名表')
 elif 'dyn'in x['args']:desc.append('独立 dnsmasq')
 elif 'coredns'in x['args']:desc.append('客户端 dnsmasq')
 elif 'native'in x['args']or x['scene']=='ui-flicker':desc.append('客户端默认 DNS')
 else:desc.append('初始访问对照')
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
 timefiles(cases)
 chosen=[x for x in cases if x['outcome']=='executed'and x['scene']in ('house','houseweb','ui-flicker') and (x['group'].startswith('pw-')or x['group']=='home3')]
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
   if x['group'] not in ('pw-waves','pw-stock','pw-setting','pw-reference'):continue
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
def switchboard(cases,stats):
 base=id2run(cases,'pw-reference',0)
 if key(base)not in stats:return ''
 v=stats[key(base)]
 ref=obj(row(base)[0]/'case.json')
 def uci(r):return sorted(s.strip() for s in (row(r)[1]/'last-guard.uci').read_text().splitlines()if s.strip())
 rows=[]
 for k,name in [(0,'passwall_watch'),(1,'passwall_log_watch')]:
  case=id2run(cases,'pw-setting',k);doc=obj(row(case)[0]/'case.json')
  assert ref['runner']==doc['runner'] and ref['kit']==doc['kit']
  assert ref['fw']==doc['fw'] and ref['client']==doc['client'] and ref['source_media']==doc['source_media']
  assert ref['args']+[['watch0','log0'][k]]==doc['args']
  original=uci(base);new=uci(case)
  before="option "+name+" '1'";after="option "+name+" '0'"
  assert before in original and after in new and sorted(after if z==before else z for z in original)==new,(key(case),name)
  rows.append(dict(reference=key(base),case=key(case),setting=name,original=1,changed_to=0,comparison_lines=len(original),runner_sha256=ref['runner'],files=len(ref['kit']),kit_equal=True,other_uci_lines_equal=True))
 dump(out/'passwall-switches.json',rows)
 return f"""**只改一个监视开关。** 同版固件、客户端、启动脚本和测试文件，逐行比较保存后的 Proxy Guard 配置。两项监视均开启的 {xref(base)}，外侧 IPv4、IPv6 分别丢 {ratio(v,'wan4')}、{ratio(v,'wan6')}。IPv4 在最初空闲期 13 次全通，开始访问后丢 30/33。暂停访问时先丢 2 个，随后连续成功 21 次。重新访问后又丢 33/36，第二次暂停后先丢 2 个，随后连续成功 22 次。同一窗口内的 42 次隔离检测均返回 200。只关闭日志监视的 {xref(id2run(cases,'pw-setting',1))}，外侧双栈各丢 67/130。只关闭服务监视的 {xref(id2run(cases,'pw-setting',0))}，外侧 IPv4 的 131 个、IPv6 的 132 个 ping 全通，43 次页面访问全部成功。此时 PassWall 的地址集合仍有 86 条增删事件，未采到插件集合标识变化。该对照用于定位触发条件。关闭监视会改变保护范围，未在用户设备上执行。[配置差异与程序核对](report/passwall-switches.json)"""
def pwsection(cases):
 stats,table,phases=details(cases)
 x=id2run(cases,'pw-ping',0);cal=id2run(cases,'pw-ping',1)
 q=stats['pw-ping/000'];win=q['window'][0]
 ui=id2run(cases,'pw-live2',0)
 board=id2run(cases,'pw-live',0)
 note=''
 if board and key(board)in stats:
  v=stats[key(board)];data=v['board']
  nblock=data.get('外网已阻断',0);nallow=data.get('已允许联网',0)
  note=f"浏览器同时打开中文 LuCI。{xref(board)} 在首次页面观察期间采到 {nblock} 次外网已阻断、{nallow} 次已允许联网。其中 {len(v['ui_busy'])} 次页面可见“防火墙更新”和“防火墙正忙，正在重试更新许可”，{len(v['ui_wait'])} 次可见“等待防火墙规则核验”。完整标题和原因以 [原始页面记录](runs/{board['run']}/browser/evidence/ui.jsonl) 为准。浏览器与网络采样频率不同。该轮开始浏览后隔离检测站点没有记录到完成的请求，页面出现连通性失败。它只用于核实界面提示。优先依据前述检测持续成功且另有网关对照的样本判断触发条件。"
 stages=("### 连续两次访问与空闲对照\n\n浏览阶段持续解析不同域名并发起 TLS 请求。空闲阶段停止新增页面请求，保留 ping、TCP、UDP 和长连接采样。阶段切换后可能仍处于前一轮恢复期。\n\n"+phases+"\n\n")if phases else ''
 return f"""## PW-01　PassWall 浏览期间反复断网

**高优先级。** iStoreOS 24.10.8、PassWall 26.12.13-r1、Xray 26.11.9-r1 和 3x-ui 3.12.0。使用 PassWall 自带的 DNS 分流，访问一组由隔离 DNS 回应的测试域名。进入正常状态后，两个网关各 154 次 ping 全通。外侧 IPv4、IPv6 各 152 次中丢了 140 次，各出现 12 段连续丢包，其中 11 段在窗口内恢复。98 组 TCP 与 UDP 中，82 组的四个标记都未在外侧收到。官方模式的隔离 HTTPS 站点在同一窗口返回 49 次 200。未开启出口 IP 核验。{xref(x)}

首次丢包相对于连续发送窗口的起点如下。使用同一台路由器虚拟机的单调时钟，采样时间与实际切换时间存在差异。

| 相对秒数 | 证据 |
| --- | --- |
| +0.30 | 外侧 IPv4 ping 正常 |
| +0.58 至 +0.68 | 隔离 DNS 回应新地址，PassWall 的 `psw_black` 新增地址事件到达 |
| +0.69 至 +0.92 | 观察到动态集合标识与现有核验结果不一致，随后出现重新核验请求 |
| +1.04 | 插件发布“等待防火墙规则核验”，`passwall_path_pending=true`，许可状态为 `revoked` |
| +1.29 至 +1.30 | 两种外侧 ping 发出并超时，网关有回应 |
| +1.79 | `healthy_ifaces` 已移除 LAN 接口，插件自身的丢弃计数上升 |
| +2.15 | 状态变为“等待新的联网许可”，随后的地址更新再次触发核验 |
| +8.36、+9.36 | 外侧 IPv4 ping 恢复，约 1 秒后再次丢包。第二段连续丢 15 个，+24.44 再次收到回应 |

{note}

**浏览器复核。** 将隔离模拟站点改为每个连接独立处理 TLS 握手，避免一个未完成的握手影响其他请求。{xref(ui)} 在同一轮里，48 次官方模式检测均返回 200，而两个外侧目标各丢 146/156 个 ping，两个网关各 158 次全部成功。100 组 TCP 和 UDP 中 89 组在外侧四路均未抵达。停止访问后快照回到允许联网。中文 LuCI 的 202 次页面采样中，148 次显示已阻断，54 次显示已允许。原始记录中结构化字段 `panel.0` 从零编号，可见文本 `visible.1` 和截图 `panel1.png` 从一编号。第 11 次采样的截图同时出现“最近一次连通性检测　通过”“防火墙正忙，正在重试更新许可”“等待防火墙规则核验”，PassWall 的 TCP、UDP 和 DNS 服务均在运行。{item(ui,'panel11.png','查看原始截图','browser')} · {item(ui,'ui.jsonl','浏览器记录','browser')} · {linke(ui,'ping','同步 ping')}

**判断依据。** 单纯增加代理域名解析结果时，未切换节点、重启 PassWall、重载防火墙或注入站点错误。运行期间监测到的客户端配置和已保存的转发规则文件均未变更。源码中 `passwall-events.sh` 第 87–96、152–155 行在增量同步前更新集合标识。`passwall-path.lua` 第 134–161 行要求现有核验结果与最新标识一致。`worker.lua` 第 1266–1289 行在路径尚未核验时撤销放行，核验通过后重新等待联网许可。这与采样顺序吻合。即使保护逻辑要求变化后重新核验，平常访问新站点就使既有连接和其他通信反复中断，构成可复现的可用性缺陷。未读取用户现场设备，无法确认现场仅有这一种原因。

**固定地址与预装列表。** 将不同测试域名始终解析到同一个已在集合中的地址，未再观察到集合标识变化，44 次页面访问成功，131 次外侧 IPv4 和 132 次 IPv6 ping 全部收到回应。{xref(id2run(cases,'pw-waves',2))}。另保留预装域名列表且不追加用户规则，验证两种内核。iStoreOS 24 + Xray 的两种外侧 ping 分别丢了 71/131、71/132，sing-box 组各丢了 73/134。前者官方模式检测 42 次、后者 40 次，都返回 200。客户端此次更新的是 `psw_gfw`。两种内核和两种集合合并到同一问题。{xref(id2run(cases,'pw-stock',0))} · {xref(id2run(cases,'pw-stock',1))}

**其他环境。** iStoreOS 25.12.6 + Xray 按预装列表分流时，网关双栈各 132 次全通，外侧各丢 68/131。OpenWrt 24.10.8 默认 DNS 和 iStoreOS 24.10.8 改用客户端 dnsmasq 的两组，四路都未抵达的组数分别为 89/103 和 80/106。后两组没有同步 ping，仅用接收端记录对照。{xref(id2run(cases,'pw-stock',2))} · {xref(id2run(cases,'pw-native',3))} · {xref(id2run(cases,'pw-native',2))}

**开关对照。** 两个全新实例使用相同的 PassWall 客户端、节点参数和访问顺序，按空闲、浏览、空闲、再浏览、空闲分成五段。启用保护的 {xref(id2run(cases,'pw-waves',0))} 外侧双栈各丢 74/131，同期 41 次隔离检测返回 200。插件日志两次出现 `PassWall generation changed`，各自随后都有“代理检测正常”。另一个实例保留 PassWall，未启用 Proxy Guard，外侧双栈各 132 次全部收到回应，页面 44 次全部成功。{xref(id2run(cases,'pw-waves',1))}。本轮两边的请求数不同，超时会拉长等待。

{switchboard(cases,stats)}

[合并时间线](report/passwall-timeline.csv) 保留主复现场景、整插件开关和单项监视开关对照。相对秒数从各轮网络连续采样开始计算，等待结束秒数为同机开机秒数。另见 {linke(id2run(cases,'pw-waves',0),'product-events','插件事件日志')} · {item(id2run(cases,'pw-waves',0),'system-filtered.log','系统日志节选')}。{item(id2run(cases,'pw-live',0),'panel17.png','实际 LuCI 防火墙更新画面','browser')}。

### 同条件与分组对照

{table}

- 表中“集合事件”按旁路看到的 PassWall 地址集合增删消息计，一次解析可以有多条。部分高频场景的消息采集达到 44,000 条上限，覆盖不完整处用 ≥ 或“未覆盖”标出。标识变化来自独立的路径状态采样，ping、内核状态和独立接收端采样不共用该上限。核验等待段按状态文件中连续出现“等待防火墙规则核验”计。两者都与实际断网次数分开计数。
- 只统计在连续收发窗口内发出并完成的请求，剔除开机、启用保护和准备期。分数为丢包数或成功数与样本总数。每个目标大约每秒 1 次真实 ICMP，等待 1 秒。四路 TCP 与 UDP 同步发起，另按接收端实际抵达的标记核对。破折号表示该轮未采集该类记录。
- 首轮独立 DNS 为额外的 dnsmasq。客户端默认 DNS 为 PassWall 内的 ChinaDNS-NG 和 dnsmasq。用于指定测试域名的用户规则为 `/etc/passwall/rules/proxy_host`，预装域名表场景不追加该规则。预装列表匹配的域名也仅由虚拟机内的本地 DNS、TLS 服务响应。未连接同名网站。
- 另用 {xref(cal)} 对照验证仪器。排除启动时段，隔离站点刻意返回 503 后两种外侧 ping 各连续丢了 11 次，网关始终可达，检测站点恢复后全部重新连通。

{stages}[按轮汇总](report/passwall.json) · [分段统计](report/passwall-windows.json) · [每段 ping 丢包](report/ping-loss.csv) · {linke(x,'ping','逐次 ping')} · {linke(x,'path-audit','路径标识')} · {linke(x,'file-events','插件事件')} · {linke(x,'kernel','内核放行集与丢包')} · {linke(x,'arrivals','外侧接收记录')}

"""

