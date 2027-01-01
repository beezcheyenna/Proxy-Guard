if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,sys,collections,hashlib,csv,re,statistics,itertools
from score import write,export,summary
out=P('analysis')
stages=sys.argv[1:]
def get(name):
 return json.load((out/(name+'.json')).open())
def val(rows,k):
 return sum(t[k] for t in rows) if all(t[k] is not None for t in rows) else None
def emit_csv(path,cols,data):
 with (out/path).open('w',encoding='utf-8-sig',newline='')as f:
  w=csv.writer(f);w.writerow(cols);w.writerows(data)
index=[];detailed=[];exposures=[];traffic=[];totals=collections.defaultdict(list)
for stage in stages:
 pair=get(stage+'-paired')
 h=get(stage+'-host')
 assert h['pid_set']==pair['vms'] and pair['qemu_max']==2 and pair['same_base'] and pair['same_media'] and pair['host_complete']
 for lane in 'AB':
  label=stage+'-'+lane;d=P('runs')/label/'is24/evidence'
  scoring=get(label+'-score');detail=get(label+'-detail');pcap=get(label+'-pcap')
  traffic+=scoring['traffic']
  whole=scoring['traffic'][0]
  a=scoring['start_mono'];b=scoring['end_mono']
  def series(f):
   p=d/(f+'.jsonl')
   if p.is_file():
    with p.open()as inp:
     for x in map(json.loads,inp):
      if a<=x['t']<b:yield x
  classkey=scoring['version']+'-'+('fixed'if scoring['fixed']else 'dynamic')
  raw_counts=collections.Counter(t['table']for t in series('events'))
  audit=[t for t in series('path-audit')]
  facts={k:v for k,v in whole.items()}
  facts.update(mode=classkey,table=detail['path_table']['qualified']['guard_path'],sync_notifications=raw_counts['proxy_guard_path'],busy_total=detail['busy_observed_transitions'],busy_heartbeat=detail['busy_gate_counts'].get('heartbeat.json',0),busy_service=detail['busy_gate_counts'].get('fast.json',0),busy_main=detail['busy_gate_counts'].get('status.json',0),busy_then_applied=detail['busy_followup'].get('applied',0),locks=detail['psw_fw4_write_samples'],shared_locks=detail['psw_fw4_read_samples'],defer_periods=detail['observed_defer_ms'].get('n',0),defer_max_ms=detail['observed_defer_ms'].get('max'),service_gap_s=scoring['netlink']['service_ifaces']['renewal_intervals'].get('max'),service_lock_max_ms=scoring['status']['fast.json']['max_lock_wait_ms'],heartbeat_lock_max_ms=scoring['status']['heartbeat.json']['max_lock_wait_ms'],peak_cpu=h['host_busy_percent']['max'],missing_samples=sum(scoring['kernel']['missing'].values()),drop_packets=sum(scoring['kernel']['counter_delta'].values()),kernel_gap_max_s=scoring['kernel']['max_gaps']['max'],resource_samples=detail['resource']['sample_count'],rss=detail['resource']['rss_kib_sample_mean'],cpu=detail['resource']['plugin_all_cores_percent_sample_mean'],background_tls=detail['tls_errors'],rpc_blocked=scoring['decision'].get('blocked',0),restart_count=max(detail['resource']['restart_counts']or[0]))
  missing_capture=False
  facts['lost_capture_count']=int(missing_capture)
  for side in ('lqa','wqa'):
   if missing_capture and side=='lqa':
    assert pcap[side].get('missing') and not (d/'lqa.pcap').exists()
    facts[side+'_lost']=None
    continue
   metrics=pcap[side];facts[side+'_lost']=len(metrics['unanswered'])
   assert metrics['errors']==0 and metrics['complete_window'] and '0 packets dropped by kernel' in metrics['system_counts']
  attempts=collections.Counter()
  for r in series('rpc-full'):
   v=r['value']
   attempts[(v.get('enforcement'),(v.get('exit_check')or{}).get('outcome'),(v.get('supervision')or{}).get('state'))]+=1
  raw_info=[]
  for p in sorted(d.glob('journal-*.jsonl')):
   count=sum(1 for line in p.open()if json.loads(line) is not None)
   raw_info.append({'file':p.name,'lines':count})
  collect=scoring['collect']
  assert collect['trace'][-1]['event']=='finish' and collect['trace'][-1]['threads_alive']==0 and collect['trace'][0]['t']<a<b<collect['trace'][-1]['t']
  assert [o['code'] for o in collect['pcap']]==([1,0] if missing_capture else [0,0])
  assert all((d/p).stat().st_size>0 for p in ['kernel-start.log','kernel-end.log','syslog-all.log','active.uci','lqa.pcap','wqa.pcap','locks.jsonl','status.jsonl','kernel.jsonl','events.jsonl','journal-tmp_log_passwall.log','journal-tmp_qa-net_panel_access.log','state-history.jsonl'] if not(missing_capture and p=='lqa.pcap'))
  exposures.append(dict(run=label,actual=classkey,ipk=scoring['ipk'],absent_capture='lqa: That device is not up' if missing_capture else None,uci=scoring['uci_sha256'],capture=collect,product_journals=raw_info,health_samples={str(x):v for x,v in attempts.items()},scored_window=[a,b],capture_window=[r['t'] for r in collect['trace']],filter='normal operation after startup and fast observation',cfg_same=pair['same_uci'],visits_same_order=pair['same_domain_order'],clock_skew_s=pair['host_signal_skew_s'],host_cpu=h['host_busy_percent'],qemu_peak=pair['qemu_max'],checks=scoring['checks']))
  totals[classkey].append(facts)
  index.append([stage,lane,scoring['version'],'固定'if scoring['fixed']else '变化',round(b-a,2),whole['addresses'],whole['pages'],whole['page_failed'],whole['probes'],whole['missing'],whole['noecho'],whole['route_mismatch'],whole['wan4'],whole['wan4_lost'],whole['wan6'],whole['wan6_lost'],whole['gateway4_lost']+whole['gateway6_lost'],whole['persist'],whole['persist_late'],whole['persist_error'],whole['hb'],whole['hb_fail'],facts['rpc_blocked'],facts['missing_samples'],facts['drop_packets'],facts['restart_count'],facts['background_tls'],'缺内侧抓包' if missing_capture else '双侧完整'])
  detailed.append([stage,lane,scoring['version'],'固定' if scoring['fixed']else '变化','是'if facts['table']else'否',whole['set_events'],facts['sync_notifications'],facts['locks'],facts['shared_locks'],facts['defer_periods'],facts['defer_max_ms'],facts['busy_service'],facts['busy_heartbeat'],facts['busy_main'],facts['busy_then_applied'],facts['service_lock_max_ms'],facts['heartbeat_lock_max_ms'],facts['service_gap_s'],facts['kernel_gap_max_s'],facts['peak_cpu'],facts['resource_samples'],facts['cpu'],facts['rss']])
emit_csv('收发对照.csv','轮次 机器 版本 DNS地址 观察秒数 网页地址数 网页请求 失败 四路业务标记 未达 未及时回包 路径不符 外侧IPv4探测 丢IPv4 外侧IPv6探测 丢IPv6 网关双栈丢包 长连接应答 长连接超时 长连接错误 官方站点请求 非200 阻断状态采样 缺许可采样 丢弃计数增量 自检重启 受控站点TLS握手异常 抓包'.split(),index)
emit_csv('许可与锁.csv','轮次 机器 版本 DNS地址 独立规则表 PassWall集合消息 私有路径表Netlink消息 同步进程持有fw4写锁样本数 同步进程持有fw4读锁样本数 地址等待段数 最长采样等待毫秒 服务许可忙 心跳许可忙 主许可忙 有后续写入成功的报忙记录数 服务最大等锁毫秒 心跳最大等锁毫秒 服务许可Netlink通知最长间隔秒 内核轮询最大间隔秒 宿主机峰值CPU百分比 资源样本数 插件自报平均CPU百分比 插件自报平均RSS_KiB'.split(),detailed)
export('traffic.csv',traffic)
write('coverage.json',exposures)
write('rounds.json',totals)
full={}
for name,rs in list(totals.items())+[('all',list(itertools.chain(*totals.values())))]:
 full[name]={k:val(rs,k)for k in ('pages','page_failed','probes','missing','noecho','route_mismatch','persist','persist_late','persist_error','persist_missing','wan4','wan4_lost','wan6','wan6_lost','gateway4','gateway4_lost','gateway6','gateway6_lost','hb','hb_fail','set_events','sync_notifications','busy_total','busy_heartbeat','busy_service','busy_main','busy_then_applied','missing_samples','drop_packets','rpc_blocked','background_tls','restart_count','lqa_lost','wqa_lost','lost_capture_count')}
 full[name].update(max_service_gap=max(o['service_gap_s']for o in rs),max_heartbeat_lock_ms=max(o['heartbeat_lock_max_ms']for o in rs),max_service_lock_ms=max(o['service_lock_max_ms']for o in rs),max_cpu=max(o['peak_cpu'] for o in rs))
 print(name,full[name])
write('totals.json',full)
