"""Cross-check sampled notifications, file publication and kernel readback. No timestamp is the exact commit instant."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,re,statistics,sys
out=P('analysis')
def write(name,head,rs):
 with (out/name).open('w',encoding='utf-8-sig',newline='')as f:
  w=csv.writer(f);w.writerow(head.split());w.writerows(rs)
def largest(ts):return round(max(t-u for u,t in zip(ts,ts[1:])),4)if len(ts)>1 else None
def lines(name):
 with (d/(name+'.jsonl')).open()as f:
  for row in f:yield json.loads(row)
def series(name):return [v for v in lines(name) if a<=v['t']<b]
def summarized(v):return '有' if v else '无'
rows=[];audits=[];probes=[];metadata=[]
for stage in sys.argv[1:]:
 for side in 'AB':
  label=stage+'-'+side
  d=P('runs')/label/'is24/evidence'
  s=json.loads((out/(label+'-score.json')).read_text())
  a,b=s['start_mono'],s['end_mono']
  fast=[v for v in series('state-history') if v['name']=='fast.json' and ((v.get('delta')or{}).get('lease_write')or{}).get('result')=='applied']
  stamps=[v['ns']/1e9 for v in fast]
  details=[v for v in series('nft-event') if v['text'].startswith('add element inet proxy_guard service_ifaces {')]
  times=[v['t']for v in details]
  events=[v for v in series('events') if v['table']=='proxy_guard' and v['name']=='service_ifaces' and v['op']==12]
  raw=[v['t']for v in events]
  kernel=series('kernel')
  counts=[v for v in kernel if 'br-lan'not in v['ifaces'].get('service_ifaces',[])]
  def readback(v):
   l=v.get('leases')or[]
   c=re.search(r'expires (\d+)s',l[l.index('timeout 6s')+1]) if 'timeout 6s' in l and len(l)>l.index('timeout 6s')+1 else None
   return int(c[1])if c else None
  valid=[u for u in map(readback,kernel)if u is not None]
  rows.append([label,s['version'],'固定'if s['fixed']else'变化',len(stamps),largest(stamps),largest([v['t']for v in fast]),len(details),largest(times),len(events),largest(raw),len(kernel),len(counts),len(valid),min(valid) if valid else None])
  decisions=series('path-audit')
  exclusive=[v['t'] for v in series('locks')if any(t[0]=='/var/run/fw4.lock'and t[1]=='WRITE' and 'passwall-path-sync.uc'in t[4]and not t[5]for t in v['holders'])]
  shared=[v['t'] for v in series('locks')if any(t[0]=='/var/run/fw4.lock'and t[1]=='READ' and 'passwall-path-sync.uc'in t[4]and not t[5]for t in v['holders'])]
  busy=(out/(label+'-busy.csv'))
  waits=[(float(v['time'])+a,v['gate'])for v in csv.DictReader(busy.open(encoding='utf-8-sig'))] if busy.is_file()else[]
  if s['fixed']:
   changes=[v for v in series('events') if v['table']=='proxy_guard_path']
   request=None
   for v in decisions:
    if v['requested'] and not request:request=v
    if request and (v['decision'].get('updated')or 0)>(request['decision'].get('updated')or 0):
     lo,hi=request['t'],v['t']
     audits.append([label,round(lo-a,4),round(hi-a,4),request['decision']['updated'],v['decision']['updated'],sum(lo<=x<=hi for x in exclusive),sum(lo<=x<=hi and g=='fast.json'for x,g in waits),sum(lo<=x<=hi and g=='heartbeat.json'for x,g in waits),sum(lo<=x['t']<=hi+2 for x in changes),request['match'],v['match'],sum(lo<=x<=hi for x in shared),sum(lo<=x<=hi and g=='status.json'for x,g in waits)])
     request=None
  service=[v for v in lines('journal-var_run_proxy-guard_checks') if a<=(v.get('details')or{}).get('heartbeat_uptime',-1)<b]
  failures=[v for v in service if not (v.get('details')or{}).get('probe_ok')]
  tls=list(lines('tls-errors'))
  pre=next(v['t']for v in lines('milestones') if v['step']=='set')
  probes.append([label,len(service),len(failures),s['traffic'][0]['hb'],s['traffic'][0]['hb_fail'],sum(v['t']<pre for v in tls),sum(a<=v['t']<b for v in tls),len(tls)])
  cap=json.loads((out/(label+'-pcap.json')).read_text())
  for name,segment in cap.items():
   metadata.append([label,'内网'if name=='lqa'else'隔离外侧',segment.get('frames_all'),segment['complete_window'],segment.get('first_relative_s'),segment.get('last_relative_s'),len(segment['unanswered'])if segment.get('unanswered')!=None else None,segment['system_counts'][-1]])
write('续期时间核对.csv','轮次机位 版本 地址 状态记录成功次数 状态文件修改时间最长间隔秒 采到成功状态最长间隔秒 nft写入通知数 nft通知最大间隔秒 Netlink写入通知数 Netlink通知最大间隔秒 内核抽样数 服务集合缺LAN样本 有服务有效期的样本 采到的最短剩余整秒',rows)
write('固定地址周期核验.csv','轮次机位 发现全量核验请求秒 核验记录更新秒 之前的核验开机秒 更新后的核验开机秒 期间同步进程持写锁样本 期间服务许可忙 期间心跳许可忙 期间及随后两秒私有表通知数 开始时标识一致 结束时标识一致 期间同步进程持READ样本 期间主许可忙',audits)
write('探测核对.csv','轮次机位 插件检测记录 插件失败记录 隔离官方接口请求 接口非200 启用前握手异常 正式观察期握手异常 采集全程握手异常',probes)
write('抓包核对.csv','轮次机位 接口 帧数 覆盖正式阶段 首帧距开始秒 末帧距结束秒 未应答ping数 采集器记录',metadata)
