if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def analyze():
 out=[];segments=[]
 for i in files:
  r,c,d,b=load(i)
  if c['result']!='executed' or c['scenario']!='flow':continue
  marker={m['step'][6:]:m['t']for m in lines(d/'milestones.jsonl')if m['step'].startswith('phase:')}
  hits={x['tag']:x['t']for x in lines(d/'arrivals.jsonl')}
  w=next((x['t']for x in lines(d/'wait.jsonl') if x.get('enforcement')=='allowing' and x['t']>=marker['return']),None)
  klog=list(lines(d/'kernel.jsonl'))
  first=next((x['t'] for x in klog if x['t']>=marker['return'] and all(x['ifaces'].get(a) for a in ('healthy_ifaces','heartbeat_ifaces','service_ifaces'))),None)
  rpcs=[p['t'] for p in lines(d/'wait.jsonl') if p.get('enforcement')=='blocked' and marker['pending']<=p['t']<=marker['cut']]
  def rnd(t):return round(t,5) if t!=None else ''
  for v in ('4','6'):
   for k in ('tcp','udp'):
    sends=[x for x in lines(d/'established.jsonl')if x['v']==v and x['proto']==k]
    cut=[x for x in sends if x['stage']=='cut'];back=[x for x in sends if x['stage']=='back']
    after=[x for x in back if x.get('ok')]
    seen=[hits[x['tag']] for x in cut if x['tag']in hits]
    during=[x for x in seen if marker['cut']<=x<marker['return']]
    allhits=sum(marker['cut']<=hits[x['tag']]<marker['return']for x in sends if x['tag']in hits)
    later=sum(x>=marker['return']for x in seen)
    row=[i,c['fw'],v,k,'145'if 'warm7' in c['script']else '12',len(cut),len(during),allhits,later,len(back),len(after),round(after[0]['t']-marker['back'],3)if after else None,simple(Counter(x.get('error','')for x in back if not x.get('ok'))),len(set(x['port']for x in sends))]
    out.append(row)
    for ent in cut:
     dt=hits.get(ent['tag'])
     segments.append([i,ent['tag'],rnd(rpcs[-1]) if rpcs else '',rnd(marker['cut']),rnd(ent['start']),rnd(marker['return']),rnd(w),rnd(first),rnd(marker['back']),rnd(dt),rnd(dt-w) if dt and w else '',rnd(dt-first)if dt and first else '',int(marker['cut']<=ent['start']<marker['return'])])
    if i in sys.argv:print(row)
 sheet('warm-edges.csv','编号 固件 IP 协议 接收端空闲秒 阻断期间提交 其中当窗抵达 期间全部抵达 其中恢复期才到达 稳定后发送 稳定后成功 首次稳定回包秒 旧连接异常 源端口数',out)
 sheet('warm-arrivals.csv','编号 标记 最近阻断读数 确认阻断段开始 提交时间 故障撤除 首次读到允许 首次观察三个集合均已恢复 复通稳定段开始 实际抵达 抵达相对允许秒 抵达相对集合恢复秒 提交在确认段内',segments)
if __name__=='__main__':analyze()

