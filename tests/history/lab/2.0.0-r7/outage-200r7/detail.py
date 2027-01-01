if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from summarize import *
def printer(period):
 r=period
 return [round(r['s'],2)]+[str(r[v][0])+'/'+str(r[v][1]) for v in ('gateway4','gateway6','wan4','wan6')]+[len(r['wan4_seg']),len(r['wan6_seg']),r['tx'],r['rx'],r['response'],r['empty'],len(r['wrong']),sum(r['elements'].values()),sum(r['structural'].values()),r['https'].get('hb.pghb.app 200',0),r['web'].get('204',0),sum(r['web'].values()),r['writes'].get('revoked',0),r['wakeups'].get('等待防火墙规则核验',0),r['empty_sets']['healthy_ifaces'],r['empty_sets']['service_ifaces'],r['kernel_gap_s'],r['max_pause'],json.dumps(r['drops'],ensure_ascii=False)]
def allruns():
 full=[];sheets=[];ex=[];events=[];packets=[];changes=[];locks=[];kernels=[]
 for p in sorted(P('runs').iterdir()):
  if not (p/'case.json').is_file():continue
  r,t=query(p);name=r['pair']
  if not 'span'in r:
   if r['status']!='in-progress':print('REVIEW',name,r['status'],p)
   continue
  a,b=r['span'];full.append(r);events+=t
  d=p/r['fw']/'evidence'
  file=lambda v:lines(d/(v+'.jsonl'))
  def periods(v):return next((z['window']for z in r['parts']if z['start']<=v-a<z['start']+z['s']),'')
  for z in [r]+r['parts']:
   sheets.append([name,z['window']]+printer(z))
   for dest in ['wan4','wan6','gateway4','gateway6']:
    for u in z[dest+'_seg']:
     ex.append([name,z['window'],dest,round(u['start']-a,3),u['n'],round(u['last']-a,3),round(u['restored']-a,3)if u['restored']else '',u.get('to_next_s','')])
  rec={x['tag']:x for x in file('arrivals')}
  for g in file('sent'):
   for z in g['probes']:
    if not a<=z['t0']<=b:continue
    k=rec.get(z['tag']);packets.append([name,periods(z['t0']),round(z['t0']-a,4),z['tag'],z['version'],z['proto'],round(k['t']-a,4)if k else '',k['source']if k else '',bool(z['echo']),z.get('retrans',''),z.get('error','')])
  for event in file('kernel'):
   if not a<=event['t']<=b:continue
   kernels.append([name,round(event['t']-a,4),*[int('br-lan'in event['ifaces'].get(x,[]))for x in ('healthy_ifaces','heartbeat_ifaces','service_ifaces')],json.dumps(total(event))])
  for u in file('state7'):
   if not a<=u['t']<=b:continue
   changes.append([name,round(u['t']-a,4),periods(u['t']),u['state'],u['why'],u.get('codes'),u.get('permit'),u.get('http'),u.get('fast'),u.get('check')])
  if r['artificial']:
   for z,y in zip(r['artificial'][::2],r['artificial'][1::2]):
    f=lambda i:z['t']<=i['t']<=y['t']
    count=sum(f(u) and u['table']=='passwall' and u['name']=='psw_black'and u['op']in(12,14)for u in file('events'))
    locks.append([name,z['label'],round(z['t']-a,3),round(y['t']-a,3),z['target'],round(y['elapsed'],3),y.get('rc'),count,any('READ' in h for h in z['detail'])])
  print(name,*printer(r)[:22],r['observer'],'config',r['configs'])
  if name in sys.argv:
   for u in r['parts']:print(' -',u['window'],*printer(u)[:22])
 dump('outages.json',full)
 sheet('windows.csv','轮次 阶段 时长 网关4丢失/总数 网关6丢失/总数 外侧4丢失/总数 外侧6丢失/总数 外侧4中断段 外侧6中断段 四路发送 抵达 回包 四路均未抵达组 偏离路径标记 地址增删事件 其他PassWall事件 探测200 网页204 网页请求 许可撤回读数 规则核验读数 健康集合空读数 服务集合空读数 内核最长间隔 调度间隔 丢包计数差',sheets)
 sheet('loss.csv','轮次 阶段 目标 首次失败相对秒 丢包数 最后失败相对秒 恢复相对秒 至恢复秒',ex)
 sheet('events.csv','轮次 相对秒 虚拟机开机秒 来源 观察项 观测值 完成相对秒',events)
 sheet('traffic-detail.csv','轮次 阶段 发送相对秒 标记 IP 协议 实际抵达相对秒 来源 回包 重传 发送端错误',packets)
 sheet('live.csv','轮次 相对秒 阶段 状态 提示 原因码 剩余许可秒 心跳HTTP 监测阶段 路径待核验',changes)
 sheet('readers.csv','轮次 阶段 持锁相对秒 释放相对秒 目标秒 实测秒 退出码 锁内地址增删事件 来宾观察到读锁',locks)
 sheet('sets.csv','轮次 相对秒 健康集合 心跳集合 服务集合 丢包计数',kernels)
if __name__=='__main__':allruns()
