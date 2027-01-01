if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def segments(rows,key,offset=0):
 seq=[];prev=None
 for s in rows:
  value=key(s)
  if value!=prev:seq.append([round(s.get('start',s['t'])-offset,3),value]);prev=value
 return seq
def sigs():
 sums=[];trans=[];links=[];txt=[];pings=[];warm=[]
 for i,r in files.items():
  _,c,d,b=load(i)
  if c['result']!='executed':continue
  sc=c['scenario']
  sent=list(lines(d/'sent.jsonl'));ping=list(lines(d/'ping.jsonl'))
  stream=list(lines(d/'keep.jsonl'));warmup=list(lines(d/'established.jsonl'))
  if not sent and not ping and not warmup and sc not in ('exitext','restart'):continue
  hits=defaultdict(list)
  for z in lines(d/'arrivals.jsonl'):hits[z['tag']].append(z)
  stamps=list(lines(d/'milestones.jsonl'))
  for g in sent:
   tags=[p['tag']for p in g['probes']]
   g['arrived']=sum(bool(hits[tag])for tag in tags)
   g['answered']=sum(p.get('echo',False)for p in g['probes'])
   links.append([i,sc,round(g['start'],3),' '.join(tags),len(tags),g['arrived'],g['answered'],' '.join(path(p,hits[p['tag']][0]if hits[p['tag']]else None)for p in g['probes'])])
  for state in ('online','pending','cut','return','back'):
   if not warmup:break
   for v in '46':
    for k in ('tcp','udp'):
     part=[q for q in warmup if q['v']==v and q['proto']==k and q['stage']==state]
     warm.append([i,state,v,k,len(part),sum(bool(hits[q['tag']])for q in part),sum(q.get('ok',False)for q in part)])
  for target in ('gateway4','gateway6','wan4','wan6'):
   p=[z for z in ping if z['target']==target]
   if not p:continue
   pings.append([i,sc,target,len(p),sum(z['ok']for z in p),json.dumps(segments(p,lambda z:z['ok']))])
  total=sum(len(g['probes'])for g in sent);arr=sum(g['arrived']for g in sent);echo=sum(g['answered']for g in sent)
  sums.append([i,sc,total,arr,echo,len(stream),sum(z.get('ok',False)for z in stream),len(ping),sum(z['ok']for z in ping)])
  if sc in ('restart','exitext')or sc.startswith('text'):
   states=[]
   for src in ['status','snapshots','transitions7']:
    for m in lines(d/(src+'.jsonl')):
     if src=='transitions7':
      y=[m.get(k)for k in ['verdict','phase','reason','causes','outcome','pending','beat','http','inconclusive','permit']]
      y.append((m.get('lease')or{}).get('expires_uptime'))
     else:
      a=m.get('state')or m['value'];e=a.get('exit_check')or{};h=a.get('heartbeat')or{}
      y=[a.get('enforcement'),a.get('phase'),a.get('reason'),a.get('block_reasons'),e.get('outcome'),e.get('mismatch_pending'),h.get('phase'),h.get('http_code'),h.get('inconclusive'),(a.get('permit')or{}).get('remaining_seconds'),(h.get('lease_write')or{}).get('expires_uptime')]
     states.append([i,sc,round(m['t'],3),src,m.get('label',m.get('key','')),*y])
   trans.extend(sorted(states,key=lambda z:z[2]))
   probes=list(lines(d/'https-begin.jsonl'))
   for j,u in enumerate(stamps):
    flag=u.get('flag')
    if flag not in ('ip-primary-timeout','ip-both-timeout','wrong-exit')and u['step'] not in ('fw4-reload',):continue
    a=u['t'];e=next((z['t']for z in stamps[j+1:]if z['step'] in ('fixture:response','end-observation','end')),stamps[-1]['t'])
    live=[g for g in sent if a<=g['start']<e]
    blocked=[g for g in live if g['arrived']==0]
    sta=sorted([m for m in states if a<=m[2]<e],key=lambda z:z[2])
    blocked_t=next((round(m[2]-a,2)for m in sta if m[5]=='blocked'),None)
    recovery=next((round(m[2]-e,2)for m in sorted(states,key=lambda z:z[2])if m[2]>=e and m[5]=='allowing'),None)
    inc=[h for h in probes if a<=h['t']<e]
    txt.append([i,sc,flag or u['step'],round(a,2),round(e-a,2),sum(h['host']=='api.ipify.org'for h in inc),sum(h['host']=='4.ident.me'for h in inc),sum(h['host']in ('hb.pghb.app','one.test','two.test')and h['status']in (200,204)and not h['delay']for h in inc),len(live),len(blocked),round(blocked[0]['start']-a,2)if blocked else None,blocked_t,recovery])
  if i in sys.argv:
   print(i,sc,sums[-1][2:],'links',str(segments(sent,lambda g:g['arrived']))[:235],'wan4',str(segments([z for z in ping if z['target']=='wan4'],lambda z:z['ok']))[:185])
   for t in txt:
    if t[0]==i:print('window',t[2:])
 sheet('continuity.csv','编号 用例 发出 抵达 响应 长连接记录 长连接响应 ping发出 ping成功',sums)
 sheet('continuous-packets.csv','编号 用例 秒 编号组 发出 抵达 回包 路径',links)
 sheet('warm.csv','编号 阶段 IP 协议 已建连接发出 接收端抵达 发送端及时回包',warm)
 sheet('ping.csv','编号 用例 目标 采样 成功 开机秒及成功变化',pings)
 sheet('transitions.csv','编号 用例 秒 来源 阶段 状态 阶段码 原因 原因码 出口 已有不符 心跳 HTTP 不确定 剩余秒 心跳许可到期秒',trans)
 sheet('windows.csv','编号 用例 场景 起点秒 持续秒 主查询 备查询 检测端成功响应记录 四路发包组 全未抵达组 首个全未抵达秒 首次记录阻断秒 窗口结束至放行秒',txt)
if __name__=='__main__':sigs()

